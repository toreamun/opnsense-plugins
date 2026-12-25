{#
 # Copyright (C) 2026 Tore Amundsen
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
 # FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR
 # BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY OR
 # CONSEQUENTIAL DAMAGES ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 # IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    'use strict';

    function fmtAge(sec) {
        if (sec === null || sec === undefined) {
            return '-';
        }
        if (sec < 60) {
            return sec + ' s';
        }
        if (sec < 3600) {
            return Math.floor(sec / 60) + ' min ' + (sec % 60) + ' s';
        }
        return Math.floor(sec / 3600) + ' h ' + Math.floor((sec % 3600) / 60) + ' min';
    }

    function orDash(value) {
        return (value === null || value === undefined || value === '') ? '-' : value;
    }

    function hbAgeCell(k) {
        if (k.hb_age === null || k.hb_age === undefined) {
            return '<span class="text-muted">-</span>';
        }
        let cls = k.stalled ? ' class="text-danger"' : '';
        return '<span' + cls + '>' + fmtAge(k.hb_age) + '</span>';
    }

    function vhidBadge(k) {
        if (!k.vhid) {
            return '';
        }
        // Match Interfaces > Overview: green pill when MASTER, default grey otherwise.
        let style = (k.carp_state === 'MASTER') ? ' style="background-color: green;"' : '';
        let title = k.carp_state ? ' title="' + k.carp_state + '"' : '';
        return ' <span class="badge badge-pill"' + style + title + '>vhid ' + k.vhid + '</span>';
    }

    function runningCell(running) {
        return running
            ? '<span class="label label-success">' + "{{ lang._('running') }}" + '</span>'
            : '<span class="label label-danger">' + "{{ lang._('stopped') }}" + '</span>';
    }

    function carpStateCell(state) {
        if (!state) {
            return '<span class="text-muted">-</span>';
        }
        let iconClass = {
            'MASTER': 'fa fa-play fa-fw text-success',
            'BACKUP': 'fa fa-play fa-fw text-muted',
            'INIT': 'fa fa-play fa-fw text-warning'
        }[state] || 'fa fa-question-circle fa-fw text-muted';
        return '<span class="' + iconClass + '"></span> ' + state;
    }

    function leasePolicyCell(k) {
        if (k.lease_policy === 'follow') {
            return '<span class="label label-info" title="'
                + "{{ lang._('Accepts a changed DHCP address and rewrites the CARP VIP to match') }}"
                + '">' + "{{ lang._('follow') }}" + '</span>';
        }
        let failoverSuffix = (k.lease_policy === 'failover')
            ? ' + ' + "{{ lang._('fail over') }}" : '';
        return '<span class="label label-default" title="'
            + "{{ lang._('Enforces the fixed reservation; a different address raises a mismatch') }}"
            + '">' + "{{ lang._('enforce') }}" + failoverSuffix + '</span>';
    }

    function leaseCell(k) {
        // A stopped keeper's heartbeat file is left over from its last run, so its
        // bound/mismatch values are stale: show it neutral (the Running column
        // already flags it), like the dashboard widget does.
        if (k.running !== true) {
            return '<span class="label label-default">' + "{{ lang._('not held') }}" + '</span>';
        }
        // A stalled keeper's last word is not the state now.
        if (k.stalled) {
            return '<span class="label label-danger" title="'
                + "{{ lang._('The keeper has written no heartbeat for a long time; its last state is not shown.') }}"
                + '">' + "{{ lang._('stalled') }}" + '</span>';
        }
        // A configuration error stops all DHCP; the keeper's log says why.
        if (k.config_error === true) {
            return '<span class="label label-danger" title="'
                + "{{ lang._('The keeper sends no DHCP until its settings are fixed; its log says why.') }}"
                + '">' + "{{ lang._('configuration error') }}" + '</span>';
        }
        if (k.mismatch === true) {
            return '<span class="label label-warning">'
                + "{{ lang._('mismatch') }}" + ': ' + orDash(k.mismatch_got) + '</span>';
        }
        if (k.bound_ip && k.bound_ip === k.request) {
            return '<span class="label label-success">' + "{{ lang._('held') }}" + '</span>';
        }
        if (k.bound_ip) {
            return '<span class="label label-warning">' + orDash(k.bound_ip) + '</span>';
        }
        // A CARP backup sends no DHCP and holds no lease of its own until it is
        // promoted, so that is its normal state, once it has said that it runs. Not holding
        // is a fault anywhere else (master, INIT, a keeper without CARP).
        if (k.carp_state === 'BACKUP' && k.hb_age !== null) {
            return '<span class="label label-default" title="'
                + "{{ lang._('A CARP backup sends no DHCP; it takes over the lease when promoted') }}"
                + '">' + "{{ lang._('standby') }}" + '</span>';
        }
        return '<span class="label label-warning">' + "{{ lang._('not held') }}" + '</span>';
    }

    function leaseTimeCell(k) {
        if (!k.lease_seconds) {
            return '-';
        }
        let cell = k.lease_seconds + ' s';
        if (k.t1) {
            let timingSourceText = (k.timing_source === 'server')
                ? "{{ lang._('from server (opt 58/59)') }}"
                : "{{ lang._('derived 0.5/0.875') }}";
            let tip = "{{ lang._('Renew T1') }}: " + k.t1 + ' s, '
                + "{{ lang._('rebind T2') }}: " + k.t2 + ' s — ' + timingSourceText;
            cell += ' <i class="fa fa-info-circle text-muted" title="' + tip + '"></i>';
        }
        return cell;
    }

    function nudgeCell(k) {
        if (!k.arp_nudge_interval) {
            return '<span class="text-muted">' + "{{ lang._('off') }}" + '</span>';
        }
        let tip = "{{ lang._('every') }}" + ' ' + k.arp_nudge_interval + ' s'
            + (k.nudge_gateway ? ' → ' + k.nudge_gateway : ' (' + "{{ lang._('gateway unknown') }}" + ')');
        let cell;
        if (k.nudge_age == null) {
            // Enabled but never sent: expected on a CARP backup, suspicious on a
            // bound master (no gateway known, or the daemon predates the setting).
            let labelClass = (k.carp_state === 'MASTER' && k.bound_ip) ? 'label-warning' : 'label-default';
            cell = '<span class="label ' + labelClass + '" title="' + tip + '">'
                + "{{ lang._('never') }}" + '</span>';
        } else {
            cell = '<span title="' + tip + '">' + fmtAge(k.nudge_age) + '</span>';
        }
        // Reachability (only once nudged): a check when the gateway replied (age in
        // the tooltip); on a bound master whose replies have gone stale, a warning
        // that the gateway may be dropping the nudge. A stalled keeper hears no replies.
        if (k.nudge_age != null && !k.stalled) {
            if (k.arp_confirmed === true) {
                cell += ' <span class="text-success" title="'
                    + "{{ lang._('Gateway confirmed reachable — last ARP reply') }}"
                    + ' ' + fmtAge(k.arp_reply_age)
                    + '"><i class="fa fa-check fa-fw"></i></span>';
            } else if (k.carp_state === 'MASTER' && k.bound_ip) {
                cell += ' <span class="text-warning" title="'
                    + "{{ lang._('No recent ARP reply from the gateway — it may be dropping the nudge') }}"
                    + '"><i class="fa fa-exclamation-triangle fa-fw"></i>'
                    + "{{ lang._('no reply') }}" + '</span>';
            }
        }
        if (k.running === true && k.carp_state === 'MASTER') {
            cell += ' <button class="btn btn-xs btn-default nudge_now" data-request="' + k.request
                + '" title="' + "{{ lang._('Send an ARP nudge now') }}" + '">'
                + '<i class="fa fa-bolt fa-fw"></i></button>';
        }
        return cell;
    }

    function vlanPcpLine(k, mtagPcp) {
        // Disabled and 0 both leave the priority to the VLAN device: nothing to show.
        if (!k.vlan_pcp) {
            return '';
        }
        let tip = "{{ lang._('802.1p priority on everything the keeper sends. On an interface that is not a VLAN, frames carry a priority tag with VLAN ID 0.') }}";
        let line = '<br><small class="text-muted" title="' + tip + '">'
            + "{{ lang._('VLAN priority') }}" + ': ' + k.vlan_pcp + '</small>';
        let warning = null;
        if (k.running === true && k.vlan_pcp_error) {
            warning = "{{ lang._('VLAN priority not applied') }}" + ' (' + k.vlan_pcp_error + '). '
                + "{{ lang._('DHCP is sent without priority. On a VLAN interface, set the priority on the VLAN device instead (Interfaces: Devices: VLAN).') }}";
        } else if (mtagPcp === 0) {
            warning = "{{ lang._('VLAN priority not applied: net.link.vlan.mtag_pcp is 0. Set it to 1 under System: Settings: Tunables.') }}";
        }
        // Visible text, like the ARP nudge's "no reply", so the warning does not
        // depend on hovering the icon; the tooltip carries the detail.
        if (warning !== null) {
            line += ' <small class="text-warning" title="' + warning + '">'
                + '<i class="fa fa-exclamation-triangle fa-fw" aria-hidden="true"></i>'
                + "{{ lang._('not applied') }}" + '</small>';
        }
        return line;
    }

    // Why "Send from the lease MAC while master" is not active, by the reason in the
    // heartbeat's vmac token (leasekeeper/vmac.py VmacState).
    const vmacReasons = {
        'no-vhid': "{{ lang._('the keeper has no CARP vhid') }}",
        'bad-vhid': "{{ lang._('the CARP vhid is not 1 to 255') }}",
        'mac-override': "{{ lang._('a Client MAC override is set') }}",
        'bad-mac': "{{ lang._('the lease MAC is not valid') }}",
        'shared-iface': "{{ lang._('another keeper has a CARP VIP on this interface') }}",
        'dhcp-wan': "{{ lang._('a DHCP client runs on this interface (it needs a static WAN address)') }}",
        'other-carp': "{{ lang._('another CARP group is on this interface') }}",
        'no-ether-node': "{{ lang._('not an Ethernet interface') }}",
        'hooks-taken': "{{ lang._('another netgraph node (such as a NetFlow capture) holds this interface') }}",
        'foreign-node': "{{ lang._('a netgraph node of another type uses the name') }}",
        'kldload': "{{ lang._('the kernel modules could not load') }}",
        'build': "{{ lang._('the build failed') }}",
        'readback': "{{ lang._('the build did not read back as wanted') }}",
        'teardown': "{{ lang._('it could not be removed and may still be active') }}",
        'ngctl': "{{ lang._('ngctl could not run, so whether it is active cannot be verified') }}"
    };

    function vmacLine(k) {
        // Only when the option is on; the keeper's log has the detail.
        if (k.vmac_egress !== true) {
            return '';
        }
        let line = '<br><small class="text-muted">' + "{{ lang._('sends from the lease MAC') }}" + ': ';
        let state = k.vmac_state;
        if (k.running !== true) {
            return line + "{{ lang._('keeper not running') }}" + '</small>';
        }
        // Running, but its heartbeat has no state for it yet (just turned on, or a
        // heartbeat line from before the restart).
        if (!state) {
            return line + "{{ lang._('no state yet') }}" + '</small>';
        }
        // A stalled keeper's last word is not the state now: the CARP event hook or a
        // stop may have removed the rewrite since. Never show it as active.
        if (k.stalled) {
            return line + '</small><small class="text-warning">'
                + "{{ lang._('not known, the keeper has stalled') }}" + '</small>';
        }
        if (state === 'built') {
            return line + '</small><small class="text-success">' + "{{ lang._('active') }}" + '</small>';
        }
        if (state === 'native') {
            return line + "{{ lang._('not while backup') }}" + '</small>';
        }
        if (state === 'unknown') {
            return line + "{{ lang._('CARP role unknown') }}" + '</small>';
        }
        let why = vmacReasons[k.vmac_reason] || orDash(k.vmac_reason);
        return line + '</small><small class="text-warning" title="' + why + '">'
            + '<i class="fa fa-exclamation-triangle fa-fw" aria-hidden="true"></i>'
            + state + ': ' + why + '</small>';
    }

    function dhcpOptionsLines(k) {
        // Codes and byte counts only: a value may hold a credential.
        let lines = '';
        if (k.send_options) {
            lines += '<br><small class="text-muted">' + "{{ lang._('sends') }}" + ': '
                + k.send_options + '</small>';
        }
        if (k.request_options) {
            lines += '<br><small class="text-muted">' + "{{ lang._('requests') }}" + ': '
                + k.request_options + '</small>';
        }
        return lines;
    }

    // The row to show when there are no keeper rows, or '' when there are. Missing data
    // (the diagnostics failed) is not an empty configuration.
    function noKeepersRow(data) {
        if (!Array.isArray(data.keepers)) {
            return '<tr><td colspan="10" class="text-danger">'
                + "{{ lang._('Could not read the keeper status') }}"
                + (data.error ? ' (' + data.error + ')' : '') + '</td></tr>';
        }
        if (data.keepers.length === 0) {
            return '<tr><td colspan="10" class="text-muted">'
                + "{{ lang._('No keepers configured.') }}" + ' '
                + "{{ lang._('If you added one: tick Enabled in it and press Apply, and check that this node has a CARP virtual IP with its address.') }}"
                + '</td></tr>';
        }
        return '';
    }

    // Why a nudge was not sent, by the status the nudge call answers (nudge_now.sh and
    // DiagnosticsController::nudgeAction).
    const nudgeFailures = {
        'not_running': "{{ lang._('The keeper is not running.') }}",
        'bad_pidfile': "{{ lang._('The keeper process could not be found: its pid file is damaged. Restart the keeper.') }}",
        'signal_failed': "{{ lang._('The keeper could not be signalled. It may have just stopped.') }}",
        'invalid': "{{ lang._('The keeper address is not a valid IPv4 address.') }}",
        'failed': "{{ lang._('The request failed.') }}"
    };

    // '' when the keeper was asked to nudge, otherwise why it could not be. The nudge itself
    // shows in the nudge age.
    function nudgeFailureText(data) {
        let status = data ? data.status : 'failed';
        if (status === 'ok') {
            return '';
        }
        return nudgeFailures[status] || nudgeFailures['failed'];
    }

    function refreshStatus() {
        ajaxGet('/api/carpvipdhcp/diagnostics/status', {}, function (data) {
            if (data === undefined) {
                return;
            }
            $('#carp_demotion').text(
                (data.carp_demotion === null || data.carp_demotion === undefined) ? '-' : data.carp_demotion
            );

            let rows = noKeepersRow(data);
            let keepers = rows === '' ? data.keepers : [];
            keepers.forEach(function (k) {
                rows += '<tr>'
                    + '<td>' + orDash(k.request) + vhidBadge(k) + '</td>'
                    + '<td><span title="' + orDash(k.iface) + '">' + orDash(k.iface_name) + '</span></td>'
                    + '<td>' + leasePolicyCell(k) + '</td>'
                    + '<td>' + carpStateCell(k.carp_state) + '</td>'
                    + '<td>' + runningCell(k.running === true) + '</td>'
                    + '<td>' + leaseCell(k) + '</td>'
                    + '<td>' + hbAgeCell(k) + '</td>'
                    + '<td>' + leaseTimeCell(k) + '</td>'
                    + '<td>' + nudgeCell(k) + '</td>'
                    + '<td>' + orDash(k.chaddr)
                    + '<br><small class="text-muted">' + "{{ lang._('client identifier') }}" + ': '
                    + orDash(k.client_id_label) + '</small>' + vmacLine(k) + vlanPcpLine(k, data.vlan_mtag_pcp)
                    + dhcpOptionsLines(k) + '</td>'
                    + '</tr>';
            });
            $('#keeper_rows').html(rows);
        });
    }

    $(document).on('click', '.nudge_now', function () {
        let btn = $(this);
        btn.prop('disabled', true);
        ajaxCall('/api/carpvipdhcp/diagnostics/nudge/' + btn.data('request'), {}, function (data) {
            let failure = nudgeFailureText(data);
            if (failure !== '') {
                BootstrapDialog.show({
                    type: BootstrapDialog.TYPE_WARNING,
                    title: "{{ lang._('ARP nudge not sent') }}",
                    message: failure
                });
            }
            // The nudge age refreshes on the next heartbeat write (<= 30 s);
            // poll a little sooner for quicker feedback.
            setTimeout(refreshStatus, 2000);
            btn.prop('disabled', false);
        });
    });

    $(document).ready(function () {
        updateServiceControlUI('carpvipdhcp');
        refreshStatus();
        setInterval(refreshStatus, 5000);
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    <div class="table-responsive">
        <table class="table table-striped">
            <thead>
                <tr>
                    <th>{{ lang._('CARP virtual IP') }}</th>
                    <th>{{ lang._('Interface') }}</th>
                    <th>{{ lang._('Lease policy') }}</th>
                    <th>{{ lang._('CARP status') }}</th>
                    <th>{{ lang._('Service') }}</th>
                    <th>{{ lang._('Lease') }}</th>
                    <th>{{ lang._('Heartbeat age') }}</th>
                    <th>{{ lang._('Lease time') }}</th>
                    <th>{{ lang._('ARP nudge') }}</th>
                    <th>{{ lang._('Lease MAC') }}</th>
                </tr>
            </thead>
            <tbody id="keeper_rows"></tbody>
        </table>
    </div>
    <div class="col-md-12">
        {{ lang._('CARP demotion (this node)') }}: <strong id="carp_demotion">-</strong>
        &nbsp;&middot;&nbsp; {{ lang._('Plugin version') }}: <strong>{{ pluginVersion }}</strong>
        <br>{{ lang._('Something not as expected?') }}
        <a href="/ui/carpvipdhcp/log">{{ lang._('Keeper log') }}</a>
        &nbsp;&middot;&nbsp;
        <a href="https://github.com/toreamun/opnsense-plugins#if-it-does-not-work" target="_blank" rel="noopener noreferrer">{{ lang._('Troubleshooting') }}</a>
    </div>
</div>
