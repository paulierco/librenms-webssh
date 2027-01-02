/**
 * Lightweight zero-dependency Prometheus metrics collector for librenms-webssh-proxy (Issue #14).
 */
export const LATENCY_BUCKETS_MS = [50, 100, 250, 500, 1000, 2500, 5000];

export function createMetrics() {
  const state = {
    sessionsTotal: 0,
    authFailuresTotal: 0,
    authCooldownBlocksTotal: 0,
    bulkTotal: 0,
    hostkeyChangesTotal: 0,
    collabJoinsTotal: 0,
    blockedCommandsTotal: 0,
    latencyCount: 0,
    latencySum: 0,
    latencyBuckets: new Array(LATENCY_BUCKETS_MS.length).fill(0),
  };

  return {
    incSessions() { state.sessionsTotal += 1; },
    incAuthFailures() { state.authFailuresTotal += 1; },
    incAuthCooldownBlocks() { state.authCooldownBlocksTotal += 1; },
    incBulk() { state.bulkTotal += 1; },
    incHostkeyChanges() { state.hostkeyChangesTotal += 1; },
    incCollabJoins() { state.collabJoinsTotal += 1; },
    incBlockedCommands() { state.blockedCommandsTotal += 1; },
    observeConnectLatency(ms) {
      const val = Math.max(0, Number(ms) || 0);
      state.latencyCount += 1;
      state.latencySum += val;
      for (let i = 0; i < LATENCY_BUCKETS_MS.length; i++) {
        if (val <= LATENCY_BUCKETS_MS[i]) {
          state.latencyBuckets[i] += 1;
        }
      }
    },
    snapshot() {
      return { ...state, latencyBuckets: [...state.latencyBuckets] };
    },
    renderPrometheus({ activeSessions = 0, bulkActive = 0 } = {}) {
      const lines = [
        '# HELP webssh_active_sessions Current active interactive SSH sessions.',
        '# TYPE webssh_active_sessions gauge',
        `webssh_active_sessions ${Number(activeSessions) || 0}`,
        '# HELP webssh_bulk_active Current running bulk SSH command executions.',
        '# TYPE webssh_bulk_active gauge',
        `webssh_bulk_active ${Number(bulkActive) || 0}`,
        '# HELP webssh_sessions_total Total SSH sessions established.',
        '# TYPE webssh_sessions_total counter',
        `webssh_sessions_total ${state.sessionsTotal}`,
        '# HELP webssh_auth_failures_total Total SSH authentication failures.',
        '# TYPE webssh_auth_failures_total counter',
        `webssh_auth_failures_total ${state.authFailuresTotal}`,
        '# HELP webssh_auth_cooldown_blocks_total Total SSH login attempts blocked by auth cooldown.',
        '# TYPE webssh_auth_cooldown_blocks_total counter',
        `webssh_auth_cooldown_blocks_total ${state.authCooldownBlocksTotal}`,
        '# HELP webssh_bulk_total Total bulk SSH command executions.',
        '# TYPE webssh_bulk_total counter',
        `webssh_bulk_total ${state.bulkTotal}`,
        '# HELP webssh_hostkey_changes_total Total detected or replaced SSH host key changes.',
        '# TYPE webssh_hostkey_changes_total counter',
        `webssh_hostkey_changes_total ${state.hostkeyChangesTotal}`,
        '# HELP webssh_collab_joins_total Total approved collaborative session joins.',
        '# TYPE webssh_collab_joins_total counter',
        `webssh_collab_joins_total ${state.collabJoinsTotal}`,
        '# HELP webssh_blocked_commands_total Total commands blocked by proxy-side role policy.',
        '# TYPE webssh_blocked_commands_total counter',
        `webssh_blocked_commands_total ${state.blockedCommandsTotal}`,
        '# HELP webssh_connect_latency_ms SSH connect/auth latency in milliseconds.',
        '# TYPE webssh_connect_latency_ms histogram',
      ];
      for (let i = 0; i < LATENCY_BUCKETS_MS.length; i++) {
        lines.push(`webssh_connect_latency_ms_bucket{le="${LATENCY_BUCKETS_MS[i]}"} ${state.latencyBuckets[i]}`);
      }
      lines.push(`webssh_connect_latency_ms_bucket{le="+Inf"} ${state.latencyCount}`);
      lines.push(`webssh_connect_latency_ms_sum ${state.latencySum}`);
      lines.push(`webssh_connect_latency_ms_count ${state.latencyCount}`);
      return lines.join('\n') + '\n';
    },
  };
}
