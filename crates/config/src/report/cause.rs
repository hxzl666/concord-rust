//! A warning requires a different outcome on this platform, an error in mihomo too,
//! or a declaration lost entirely in a Concord-only feature.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Android,
    Macos,
    Windows,
}

impl Platform {
    pub const ALL: [Platform; 4] = [
        Platform::Linux,
        Platform::Android,
        Platform::Macos,
        Platform::Windows,
    ];

    pub const TARGET: Platform = if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_vendor = "apple") {
        Platform::Macos
    } else {
        Platform::Linux
    };

    pub fn linux_kernel(self) -> bool {
        matches!(self, Platform::Linux | Platform::Android)
    }
}

impl Default for Platform {
    fn default() -> Self {
        Platform::TARGET
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    All,
    /// Not Android, where mihomo gets the TUN's addresses from the host.
    Desktop,
    /// Desktop Linux: mihomo turns `auto-redirect` off elsewhere, and only there reads the
    /// capture filters.
    Linux,
}

impl Reach {
    pub fn includes(self, platform: Platform) -> bool {
        match self {
            Reach::All => true,
            Reach::Desktop => platform != Platform::Android,
            Reach::Linux => platform == Platform::Linux,
        }
    }
}

macro_rules! causes {
    ($($(#[$doc:meta])* $name:ident: $code:literal, $reach:ident;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Cause {
            $($(#[$doc])* $name,)*
        }

        impl Cause {
            pub const ALL: &'static [Cause] = &[$(Cause::$name,)*];

            /// Stable across releases, unlike the message.
            pub fn code(self) -> &'static str {
                match self {
                    $(Cause::$name => $code,)*
                }
            }

            pub fn reach(self) -> Reach {
                match self {
                    $(Cause::$name => Reach::$reach,)*
                }
            }
        }
    };
}

causes! {
    ProxyQuarantined: "proxy_quarantined", All;
    GroupMembersDropped: "group_members_dropped", All;
    GroupRefused: "group_refused", All;
    GroupDefaultIgnored: "group_default_ignored", All;
    ProviderEmptied: "provider_emptied", All;
    RuleUnknownScript: "rule_unknown_script", All;
    HostUnknownScript: "invalid_host", All;
    DnsUpstreamSkipped: "not_applied", All;
    DnsFallbackDropped: "not_applied", All;
    DhcpAsSystem: "dhcp_as_system", All;
    ListenerSkipped: "listener_skipped", All;
    ListenerWithoutTls: "listener_option", All;
    PortOutOfRange: "out_of_range", All;
    MitmSection: "mitm_section", All;
    MitmLine: "mitm_line", All;
    TunAddress: "unsupported_key", Desktop;
    TunCapture: "unsupported_key", Linux;
    TunInvalid: "unsupported_key", All;
    TunDnsMode: "unsupported_key", Desktop;
    TunUnsupported: "unsupported_key", All;
}

impl Cause {
    /// What ignoring it does, said only where it does that.
    pub fn consequence(self) -> &'static str {
        match self {
            Cause::TunAddress | Cause::TunCapture => {
                ", so the TUN captures other traffic than the profile says"
            }
            Cause::TunDnsMode => ", so the TUN takes over the system's DNS all the same",
            _ => "",
        }
    }
}
