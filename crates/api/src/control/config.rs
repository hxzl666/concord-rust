use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::sync::lock;
use concord_common::{CoreOptions, Origin};
use concord_engine::{
    ControllerCors, Failure, IpCidr, LifeTicket, OnCommitted, Outcome, ProfileSource, SetupRequest,
    TunPatch as EngineTunPatch, UpdateRequest, ops,
};
use concord_proto::ApiError;
use concord_proto::types::*;
use serde_json::Value;

use super::{
    Control, ControllerOverrides, ControllerSettings, ControllerTls, ProfileOrigin, core_error,
    data_error,
};
use crate::convert;

/// The profile a core running on its own was started with.
pub enum StartedProfile {
    File(PathBuf),
    /// Applied without persisting to `<home>/config.yaml`.
    Inline(Vec<u8>),
    /// The working `config.yaml` itself.
    Working,
}

/// What `reload_profile_as` reads.
pub enum Reload {
    Text(String),
    Path(String),
    /// The file the core was started with, or the working profile.
    Started,
}

/// How a commit settles: whether it loads the profile it installed, and
/// the origin a reload reads again once it has.
struct CommitMeta {
    loads: bool,
    new_source: Option<ProfileOrigin>,
    /// Held until settle, so a reload cancelled after hand-over still
    /// blocks the next reload until its origin has landed.
    reloading: Option<tokio::sync::OwnedMutexGuard<()>>,
}

fn core_options(options: Options) -> CoreOptions {
    CoreOptions {
        test_url: concord_common::TestUrl::new(&options.test_url),
        skip_cert_verify: options.skip_cert_verify,
        delay_test_timeout: options.delay_test_timeout,
        mitm_capture: options.mitm_capture,
        mitm_trusted_ca: options.mitm_trusted_ca,
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
    }
}

impl Control {
    /// Applies `started` and, once it installs, records it as the profile
    /// reloads read again, under the same lock as every other reload: a
    /// concurrent payload cannot slip between reading it and recording it,
    /// and a failed or cancelled load leaves the origin as it was.
    pub async fn load_started_profile(
        &self,
        origin: Origin,
        started: StartedProfile,
    ) -> Result<ConfigApplyResult, ApiError> {
        // The ticket is taken before queueing: a reload that waits out a
        // shutdown and a new init belongs to the lifetime it arrived in.
        let ticket = self.life_ticket()?;
        let reloading = self.queue_reload().await;
        let started = match started {
            StartedProfile::File(path) => ProfileOrigin::File(path),
            StartedProfile::Inline(bytes) => ProfileOrigin::Inline(bytes),
            StartedProfile::Working => ProfileOrigin::Working,
        };
        self.reload_locked(
            ticket,
            origin,
            Reload::Started,
            false,
            Some(started),
            reloading,
        )
        .await
    }

    /// Startup CLI/env overrides for standalone controller settings (`-ext-ctl`, `-ext-ui`, `-secret`).
    pub fn set_cli_controller_overrides(&self, overrides: ControllerOverrides) {
        *lock(&self.controller_overrides) = overrides;
    }

    /// Startup CLI age secret key (`-age-secret-key`) forwarded to the engine.
    pub fn set_cli_age_secret_key(&self, key: Option<String>) {
        self.engine.set_cli_age_secret_key(key);
    }

    /// Startup CLI watchdog defaults (`concord run`): lower precedence than explicit host patches,
    /// higher than profile YAML, and preserved across `SIGHUP` and controller reloads.
    pub fn set_cli_watchdog_options(&self, options: Options) {
        self.engine.set_cli_watchdog_options(&core_options(options));
    }

    /// mihomo's `PUT /configs` for a core running on its own: a text profile
    /// replaces the working `config.yaml` whole, after it validates, and is
    /// applied as `concord run` applies it; a path profile is read in place
    /// and leaves `config.yaml` untouched. A path must be absolute and inside
    /// the home directory or a configured `SAFE_PATHS` root (when unprivileged).
    pub async fn reload_profile_as(
        &self,
        origin: Origin,
        reload: Reload,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.reload_profile_with_force(origin, reload, false).await
    }

    /// As [`Self::reload_profile_as`]; when `force` is true (`PUT /configs?force=true`),
    /// controller settings from the reloaded profile are applied as on a full load
    /// (still subject to CLI overrides).
    pub async fn reload_profile_with_force(
        &self,
        origin: Origin,
        reload: Reload,
        force: bool,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let reloading = self.queue_reload().await;
        self.reload_locked(ticket, origin, reload, force, None, reloading)
            .await
    }

    async fn queue_reload(&self) -> tokio::sync::OwnedMutexGuard<()> {
        struct Waiter<'a>(&'a AtomicUsize);
        impl Drop for Waiter<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.reload_waiters.fetch_add(1, Ordering::SeqCst);
        let _waiter = Waiter(&self.reload_waiters);
        self.profile_reload.clone().lock_owned().await
    }

    /// Reloads queued behind the one in force; a test synchronization point.
    #[doc(hidden)]
    pub fn reload_waiters(&self) -> usize {
        self.reload_waiters.load(Ordering::SeqCst)
    }

    async fn reload_locked(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        reload: Reload,
        force: bool,
        started_override: Option<ProfileOrigin>,
        reloading: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<ConfigApplyResult, ApiError> {
        // The ticket was taken before queueing on `profile_reload`: a reload
        // that waited out a shutdown and a new init must not open its file
        // in the new lifetime.
        if self.engine.life_ticket().ok() != Some(ticket) {
            return Err(core_error(Failure::EngineBusy("shutting_down")));
        }
        self.require_initialized()?;
        if self.host_owned() {
            return Err(ApiError::unsupported_capability(
                "profile_reload",
                "the host owns the profile",
            ));
        }
        let started = started_override
            .clone()
            .or_else(|| lock(&self.profile_source).clone());
        let loads = origin == Origin::Host || force || matches!(reload, Reload::Started);
        let mut new_source = started_override;
        let source = match reload {
            Reload::Text(text) => {
                new_source = Some(ProfileOrigin::Working);
                ProfileSource::Text(text.into_bytes())
            }
            Reload::Path(path) => {
                if !Path::new(&path).is_absolute() {
                    return Err(ApiError::invalid_field(
                        "path",
                        "path is not a absolute path",
                    ));
                }
                let file = self
                    .engine
                    .read_profile_file_safe(path.clone())
                    .await
                    .map_err(|failure| ApiError::invalid_field("path", failure.to_string()))?;
                new_source = Some(ProfileOrigin::File(PathBuf::from(path)));
                ProfileSource::InPlaceFile(file)
            }
            Reload::Started => match started {
                Some(ProfileOrigin::File(path)) => ProfileSource::InPlaceFile(
                    self.engine
                        .read_started_file(self.read_scope(), path)
                        .await
                        .map_err(|failure| ApiError::internal(failure.to_string()))?,
                ),
                Some(ProfileOrigin::Inline(bytes)) => ProfileSource::Inline(bytes),
                Some(ProfileOrigin::Working) | None => ProfileSource::Started,
            },
        };
        let profile_error = |failure: Failure| match failure {
            Failure::Open { .. } => ApiError::internal(failure.to_string()),
            Failure::Config(err) => ApiError::invalid_field("profile", err.to_string()),
            failure => core_error(failure),
        };
        let params = ConfigApplyParams::default();
        self.config_apply_with(
            ticket,
            origin,
            source,
            params,
            profile_error,
            CommitMeta {
                loads,
                new_source,
                reloading: Some(reloading),
            },
        )
        .await
    }

    pub async fn config_apply_as(
        &self,
        origin: Origin,
        mut params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let source = match (params.profile.take(), params.overlay.take()) {
            (Some(profile), overlay) => ProfileSource::Merged {
                path: profile.path,
                overlay: overlay
                    .map(|overlay| overlay.to_string())
                    .unwrap_or_default(),
            },
            (None, Some(_)) => {
                return Err(ApiError::invalid_field(
                    "overlay",
                    "an overlay needs the profile it is applied to",
                ));
            }
            (None, None) => ProfileSource::Working,
        };
        self.config_apply_with(
            ticket,
            origin,
            source,
            params,
            core_error,
            CommitMeta {
                loads: false,
                new_source: None,
                reloading: None,
            },
        )
        .await
    }

    async fn config_apply_with(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        source: ProfileSource,
        params: ConfigApplyParams,
        error: impl FnOnce(Failure) -> ApiError,
        meta: CommitMeta,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.require_initialized()?;
        let _answering = self.engine.hold_first_loads();
        let mut host = params.host.unwrap_or_default();
        let host_credential = host.host_credential.take();
        let warnings = self
            .engine
            .setup_with(
                ticket,
                origin,
                SetupRequest {
                    source,
                    selected: params.selection,
                    options: core_options(params.options),
                },
                host_credential,
                Some(self.on_committed(ticket, host, meta)),
            )
            .await
            .map_err(error)?;
        Ok(ConfigApplyResult {
            warnings: warnings.into_iter().map(convert::warning).collect(),
        })
    }

    /// Settles the commit on its own task, so a request that goes away leaves nothing undone.
    fn on_committed(
        &self,
        ticket: LifeTicket,
        host: HostSettings,
        meta: CommitMeta,
    ) -> OnCommitted {
        let control = self.this.clone();
        Box::new(move |outcome| {
            if let Some(control) = control.upgrade() {
                control.settle(ticket, outcome, host, meta);
            }
        })
    }

    /// Publishes how a commit of `ticket` ended; the controller settings take effect only with
    /// the request's own profile or patch: a host's from what it sent, a core running on its
    /// own, when it `loads` its profile, from the profile it installed.
    fn settle(
        &self,
        ticket: LifeTicket,
        outcome: Outcome<'_>,
        host: HostSettings,
        meta: CommitMeta,
    ) {
        let CommitMeta {
            loads,
            new_source,
            reloading: _reloading,
        } = meta;
        match outcome {
            Outcome::Installed { general, tls } => {
                // In commit order, on the commit's own task: a request
                // dropped after hand-over still leaves the origin naming
                // the profile that was installed.
                if let Some(source) = new_source {
                    *lock(&self.profile_source) = Some(source);
                }
                self.bus.gate().set_level(general.log_level);
                if loads {
                    let overrides = lock(&self.controller_overrides).clone();
                    self.set_external_controller(
                        ControllerSettings {
                            address: overrides
                                .address
                                .unwrap_or_else(|| general.external_controller.clone()),
                            tls_address: overrides
                                .tls_address
                                .unwrap_or_else(|| general.external_controller_tls.clone()),
                            unix_address: overrides
                                .unix_address
                                .unwrap_or_else(|| general.external_controller_unix.clone()),
                            routing_mark: overrides
                                .routing_mark
                                .unwrap_or(general.external_controller_routing_mark),
                            doh_path: general.external_doh_server.clone(),
                            tls: ControllerTls {
                                certificate: tls.certificate.clone(),
                                private_key: tls.private_key.clone(),
                                client_auth_type: tls.client_auth_type.clone(),
                                client_auth_cert: tls.client_auth_cert.clone(),
                                ech_key: tls.ech_key.clone(),
                            },
                            home: self
                                .engine
                                .home()
                                .map(|home| home.root().to_path_buf())
                                .unwrap_or_default(),
                            secret: overrides.secret.unwrap_or_else(|| general.secret.clone()),
                            cors: general.external_controller_cors.clone(),
                            external_ui: overrides
                                .external_ui
                                .unwrap_or_else(|| general.external_ui.clone()),
                            external_ui_name: general.external_ui_name.clone(),
                            generation: 0,
                        },
                        true,
                    );
                } else {
                    self.adopt_host_controller(host);
                }
                self.publish(Some(ticket), None);
            }
            Outcome::InstalledDefault { log_level } => {
                self.bus.gate().set_level(log_level);
                self.publish(Some(ticket), None);
            }
            Outcome::Failed(failure) => {
                self.publish(Some(ticket), Some(&ApiError::internal(failure.to_string())));
            }
        }
        self.refresh();
    }

    pub async fn config_update_as(
        &self,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_configured()?;
        self.commit_config_update(ticket, origin, request, HostSettings::default())
            .await
    }

    pub(super) async fn config_patch(
        &self,
        params: ConfigPatchParams,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        let host = HostSettings {
            external_controller: params.external_controller.clone(),
            secret: params.secret.clone(),
            external_controller_cors: params.external_controller_cors.clone(),
            ..HostSettings::default()
        };
        self.require_configured()?;
        let request = UpdateRequest {
            tun: params
                .tun
                .map(|tun| {
                    Ok::<_, ApiError>(EngineTunPatch {
                        enable: tun.enable,
                        device: tun.device,
                        auto_route: tun.auto_route,
                        auto_detect_interface: tun.auto_detect_interface,
                        dns_hijack: tun.dns_hijack,
                        route_address: prefixes(tun.route_address)?,
                        route_exclude_address: prefixes(tun.route_exclude_address)?,
                        mtu: tun.mtu,
                        strict_route: tun.strict_route,
                        congestion_controller: tun.congestion_controller,
                        udp_timeout: tun.udp_timeout,
                        disable_icmp_forwarding: tun.disable_icmp_forwarding,
                        include_interface: tun.include_interface,
                        exclude_interface: tun.exclude_interface,
                        include_uid: tun.include_uid,
                        exclude_uid: tun.exclude_uid,
                        exclude_src_port: tun.exclude_src_port,
                        exclude_dst_port: tun.exclude_dst_port,
                    })
                })
                .transpose()?,
            allow_lan: params.allow_lan,
            bind_address: params.bind_address,
            lan_allowed_ips: prefixes(params.lan_allowed_ips)?,
            lan_disallowed_ips: prefixes(params.lan_disallowed_ips)?,
            mixed_port: params.mixed_port,
            port: params.port,
            socks_port: params.socks_port,
            redir_port: params.redir_port,
            tproxy_port: params.tproxy_port,
            skip_auth_prefixes: prefixes(params.skip_auth_prefixes)?,
            find_process_mode: params.find_process_mode.map(convert::engine_lookup),
            mode: params.mode.map(convert::engine_mode),
            log_level: params.log_level.map(convert::engine_level),
            ipv6: params.ipv6,
            tcp_concurrent: params.tcp_concurrent,
            unified_delay: params.unified_delay,
            authentication: params.authentication,
            host_credential: params.host_credential,
            geo_auto_update: params.geo_auto_update,
            geo_update_interval: params.geo_update_interval,
            geox_url: params.geox_url,
            global_ua: params.global_ua,
            routing_mark: params.routing_mark,
            keep_alive_idle: params.keep_alive_idle,
            keep_alive_interval: params.keep_alive_interval,
            disable_keep_alive: params.disable_keep_alive,
            interface_name: params.interface_name,
            sniffing: params.sniffing,
            options: params.options.map(core_options),
        };
        self.commit_config_update(ticket, Origin::Host, request, host)
            .await
    }

    async fn commit_config_update(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        host: HostSettings,
    ) -> Result<ChangeSeq, ApiError> {
        let seq = self
            .engine
            .update_with(
                ticket,
                origin,
                request,
                Some(self.on_committed(
                    ticket,
                    host,
                    CommitMeta {
                        loads: false,
                        new_source: None,
                        reloading: None,
                    },
                )),
            )
            .await
            .map_err(core_error)?;
        Ok(ChangeSeq { seq })
    }

    pub(super) async fn config_apply(
        &self,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as(Origin::Host, params).await
    }

    fn adopt_host_controller(&self, host: HostSettings) {
        let HostSettings {
            external_controller,
            secret,
            external_controller_cors,
            ..
        } = host;
        if !self.host_owned()
            || !self.configured()
            || (external_controller.is_none()
                && secret.is_none()
                && external_controller_cors.is_none())
        {
            return;
        }
        let mut next = self.controller.borrow().clone();
        if let Some(address) = external_controller {
            next.address = address;
        }
        if let Some(secret) = secret {
            next.secret = secret;
        }
        if let Some(cors) = external_controller_cors {
            next.cors = ControllerCors::or_defaults(cors.allow_origins, cors.allow_private_network);
        }
        self.set_external_controller(next, false);
    }

    pub(super) async fn config_general(&self, _params: Empty) -> Result<GeneralState, ApiError> {
        self.require_configured()?;
        self.engine
            .general()
            .await
            .map(convert::general_state)
            .ok_or_else(|| ApiError::conflict("initialized", "config.apply has not run"))
    }

    pub(super) async fn config_validate(
        &self,
        params: ConfigValidateParams,
    ) -> Result<ConfigValidateResult, ApiError> {
        let context = self.engine.load_context();
        let message = ops::validate_config(self.read_scope(), params.profile.path, context)
            .await
            .map_err(data_error)?;
        Ok(ConfigValidateResult {
            issues: message.into_iter().map(Issue::message).collect(),
        })
    }

    pub(super) async fn config_decrypt(
        &self,
        params: ConfigDecryptParams,
    ) -> Result<TextResult, ApiError> {
        let text = ops::decrypt_config(self.read_scope(), params.profile.path, params.key)
            .await
            .map_err(data_error)?;
        self.text_result(params.output, text)
    }

    pub(super) async fn config_read(
        &self,
        params: ConfigReadParams,
    ) -> Result<ConfigReadResult, ApiError> {
        let mut config = ops::read_config(self.read_scope(), params.profile.path)
            .await
            .map_err(data_error)?;
        if let Value::Object(map) = &mut config
            && let Some(rules) = map.remove("rule")
        {
            map.insert("rules".to_string(), rules);
        }
        match params.output {
            Output::Inline { .. } => Ok(ConfigReadResult {
                config: Some(config),
                file: None,
                size: None,
            }),
            Output::File { file } => {
                let bytes = serde_json::to_vec(&config)
                    .map_err(|err| ApiError::internal(err.to_string()))?;
                let size = self.write_output(&file, &bytes)?;
                Ok(ConfigReadResult {
                    config: None,
                    file: Some(file),
                    size: Some(size),
                })
            }
        }
    }
}

fn prefixes(texts: Option<Vec<String>>) -> Result<Option<Vec<IpCidr>>, ApiError> {
    texts
        .map(|texts| {
            texts
                .iter()
                .map(|text| {
                    text.parse()
                        .map_err(|_| ApiError::invalid_params(format!("invalid prefix: {text}")))
                })
                .collect()
        })
        .transpose()
}
