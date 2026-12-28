use masque_production_proofs::concurrency;

#[test]
fn routing_publication() {
    concurrency::routing_publication(false);
}

#[test]
fn migration_accounting() {
    concurrency::migration_accounting(false);
}

#[test]
fn routing_publication_after_delta_eviction() {
    concurrency::routing_publication(true);
}

#[test]
fn migration_accounting_same_bucket() {
    concurrency::migration_accounting(true);
}

#[test]
fn account_tunnel_quota_concurrency_cap_1() {
    concurrency::account_tunnel_quota_concurrency(1);
}

#[test]
fn account_tunnel_quota_concurrency_cap_2() {
    concurrency::account_tunnel_quota_concurrency(2);
}

#[test]
fn account_tunnel_quota_shared_account_id_concurrency() {
    concurrency::account_tunnel_quota_shared_account_id_concurrency(2);
}

#[test]
fn h2_ip_fin_drains_ptb_control_closed_first() {
    concurrency::h2_ip_fin_drains_accepted_ptb_before_close(true);
}

#[test]
fn h2_ip_fin_drains_ptb_ptb_closed_first() {
    concurrency::h2_ip_fin_drains_accepted_ptb_before_close(false);
}

#[test]
fn forwarded_tun_batch_permits_conserved_under_partial_drain_and_backpressure() {
    concurrency::forwarded_tun_batch_permits_conserved_under_partial_drain_and_backpressure();
}

#[test]
fn forwarded_tun_batch_permits_reclaimed_on_receiver_shutdown() {
    concurrency::forwarded_tun_batch_permits_reclaimed_on_receiver_shutdown();
}

#[test]
fn forwarded_tun_batch_invalid_packet_and_full_sink_release_permits() {
    concurrency::forwarded_tun_batch_invalid_packet_and_full_sink_release_permits();
}

#[test]
fn dns_coalesce_single_flight_and_cache_publication() {
    concurrency::dns_coalesce_single_flight_and_cache_publication();
}

#[test]
fn dns_coalesce_leader_cancel_wakes_and_elects_replacement() {
    concurrency::dns_coalesce_leader_cancel_wakes_and_elects_replacement();
}

#[test]
fn dns_coalesce_zero_ttl_invalidates_stale_and_never_caches() {
    concurrency::dns_coalesce_zero_ttl_invalidates_stale_and_never_caches();
}

#[test]
fn dns_coalesce_error_and_incomplete_never_cached_and_propagate() {
    concurrency::dns_coalesce_error_and_incomplete_never_cached_and_propagate();
}

#[test]
fn dns_coalesce_in_flight_cap_and_follower_drop_safety() {
    concurrency::dns_coalesce_in_flight_cap_and_follower_drop_safety();
}

#[test]
fn doq_slot_concurrent_install_and_stale_eviction_never_drops_fresh_gen() {
    concurrency::doq_slot_concurrent_install_and_stale_eviction_never_drops_fresh_gen();
}

#[test]
fn doq_slot_retry_policy_never_retries_fresh_or_invalid_data() {
    concurrency::doq_slot_retry_policy_never_retries_fresh_or_invalid_data();
}
