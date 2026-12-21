use super::*;

#[tokio::test]
async fn engine_drop_with_active_watchdog_clears_published_pressure() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(1),
            memory_report_only: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    wait_for_pressure(MemoryPressure::Critical).await;
    let engine = Arc::downgrade(&fx.engine);
    drop(fx);
    assert!(engine.upgrade().is_none());
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
}

#[tokio::test]
async fn concurrent_init_and_shutdown_serialize_and_allow_reinitializing() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let home = tempfile::tempdir().unwrap();
    let held_config = fx.engine.lock_state_for_test().await;
    let mut init = Box::pin(fx.engine.init_async(home.path().to_str().unwrap(), 51));
    assert!(poll_once(&mut init).await.is_pending());
    let mut shutdown = Box::pin(fx.engine.shutdown());
    assert!(poll_once(&mut shutdown).await.is_pending());
    assert!(fx.engine.life_ticket().is_err());
    drop(held_config);

    let (result, ()) = tokio::time::timeout(PATIENCE, async { tokio::join!(init, shutdown) })
        .await
        .unwrap();
    result.unwrap();
    assert!(fx.engine.home().is_none());
    assert!(fx.engine.life_ticket().is_err());

    fx.engine
        .init_async(fx.dir.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    fx.engine.set_pressure(2);
    let held_tun = fx.engine.lock_tun_for_test().await;
    let mut shutdown = Box::pin(fx.engine.shutdown());
    assert!(poll_once(&mut shutdown).await.is_pending());

    let mut init = Box::pin(fx.engine.init_async(home.path().to_str().unwrap(), 52));
    assert!(poll_once(&mut init).await.is_pending());
    assert_eq!(fx.engine.sdk_version(), 0);
    assert!(fx.engine.life_ticket().is_err());

    drop(held_tun);
    let (result, ()) = tokio::time::timeout(PATIENCE, async { tokio::join!(init, shutdown) })
        .await
        .unwrap();
    result.unwrap();
    assert_eq!(fx.engine.home().unwrap().root(), home.path());
    assert_eq!(fx.engine.sdk_version(), 52);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    let ((), ()) = tokio::time::timeout(PATIENCE, async {
        tokio::join!(fx.engine.shutdown(), fx.engine.shutdown())
    })
    .await
    .unwrap();
    assert!(fx.engine.life_ticket().is_err());
}
