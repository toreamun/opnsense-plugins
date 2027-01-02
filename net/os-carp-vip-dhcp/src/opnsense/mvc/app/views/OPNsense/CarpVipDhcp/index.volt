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
    // Base dialogs have no declarative "show-if-other-field", so field couplings are
    // toggled in JS, mirroring the core pattern (the OpenVPN instance dialog does the
    // same). Hidden rows keep their values (the daemon ignores an inapplicable field);
    // this only declutters the dialog. A row the form marks advanced (core renders it with
    // data-advanced="true") also needs advanced mode on, gated on the toggle state exactly
    // as core does, so the script follows the form's basic/advanced choice by itself.
    function cvdToggleConditionalFields() {
        const advancedOn = $("#DialogKeeper [id^='show_advanced_']").hasClass("fa-toggle-on");
        function toggleRow(id, show) {
            const row = $("#keeper\\." + id).closest("tr");
            row.toggle(show && (advancedOn || row.attr("data-advanced") !== "true"));
        }

        // Backup egress needs "Own default route by CARP role" on observe/enforce; its
        // sub-fields need the feature enabled, and the prefix list needs the prefixes form.
        const defaultRouteModeOn = $("#keeper\\.defaultRouteMode").val() !== "off";
        const backupEgressOn = defaultRouteModeOn && $("#keeper\\.backupEgress").is(":checked");
        toggleRow("backupEgress", defaultRouteModeOn);
        toggleRow("backupEgressForm", backupEgressOn);
        toggleRow("backupEgressGateway", backupEgressOn);
        toggleRow("backupEgressInterface", backupEgressOn);
        toggleRow("backupEgressPrefixes", backupEgressOn && $("#keeper\\.backupEgressForm").val() === "prefixes");
    }

    $(document).ready(function () {
        $("#grid-keepers").UIBootgrid({
            search: '/api/carpvipdhcp/settings/searchKeeper',
            get: '/api/carpvipdhcp/settings/getKeeper/',
            set: '/api/carpvipdhcp/settings/setKeeper/',
            add: '/api/carpvipdhcp/settings/addKeeper/',
            del: '/api/carpvipdhcp/settings/delKeeper/',
            toggle: '/api/carpvipdhcp/settings/toggleKeeper/'
        });
        updateServiceControlUI('carpvipdhcp');
        $("#reconfigureAct").SimpleActionButton();

        // Re-evaluate when the dialog opens (values are mapped in without firing change),
        // when any trigger field changes, and after the advanced-mode toggle (deferred so
        // it runs once the framework has shown/hidden the advanced rows).
        const cvdTriggers = "#keeper\\.defaultRouteMode, #keeper\\.backupEgress, "
            + "#keeper\\.backupEgressForm";
        $("#DialogKeeper").on("shown.bs.modal", function () { setTimeout(cvdToggleConditionalFields, 0); });
        $(cvdTriggers).on("change", cvdToggleConditionalFields);
        $("#DialogKeeper").on("click", "[id^='show_advanced_']", function () {
            setTimeout(cvdToggleConditionalFields, 0);
        });
    });
</script>

{# Without a keeper the page opens on the introduction: that is a new user. #}
{% set github = 'https://github.com/toreamun/opnsense-plugins' %}
<ul class="nav nav-tabs" role="tablist">
    <li{% if hasKeepers %} class="active"{% endif %}><a data-toggle="tab" href="#keepers">{{ lang._('Keepers') }}</a></li>
    <li{% if not hasKeepers %} class="active"{% endif %}><a data-toggle="tab" href="#introduction">{{ lang._('Introduction') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="keepers" class="tab-pane fade{% if hasKeepers %} in active{% endif %}">
        <table id="grid-keepers" class="table table-condensed table-hover table-striped"
               data-editDialog="DialogKeeper" data-editAlert="carpvipdhcpChangeMessage">
            <thead>
                <tr>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="carpVip" data-width="15em" data-type="string">{{ lang._('CARP virtual IP') }}</th>
                    <th data-column-id="leasePolicy" data-width="18em" data-type="string">{{ lang._('IPv4 lease policy') }}</th>
                    <th data-column-id="aliasName" data-width="10em" data-type="string">{{ lang._('Sync alias') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary">
                            <span class="fa fa-plus"></span>
                        </button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default">
                            <span class="fa fa-trash-o"></span>
                        </button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>
    <div id="introduction" class="tab-pane fade{% if not hasKeepers %} in active{% endif %}">
        <div class="col-md-12">
            <br>
            {# the banner's own background, out to both sides of it #}
            <div style="background: #0c2233; border-radius: 9px; text-align: center;">
                <img src="{{ cache_safe('/ui/assets/carpvipdhcp-banner.svg') }}" alt="os-carp-vip-dhcp" style="width: 100%; max-width: 640px;">
            </div>
            <h2>{{ lang._('Keep your WAN address when a node fails') }}</h2>
            <p>{{ lang._('This plugin keeps a DHCP lease alive for a CARP virtual IP. When one OPNsense node fails, the other takes over the same WAN address.') }}</p>
            <p>{{ lang._('%sYou need it if%s you run two OPNsense nodes with CARP, and your ISP gives you the WAN address by DHCP. For a static or PPPoE WAN you do not need it.') | format('<b>', '</b>') }}</p>
            <h3>{{ lang._('Before you start') }}</h3>
            <ul>
                <li>{{ lang._('CARP works between the nodes, and both WAN ports are on the same switch as the ISP line.') }}</li>
                <li>{{ lang._('There is an IPv4 CARP virtual IP on the WAN, under %sInterfaces: Virtual IPs%s. You do not need to know the address yet: use the one you have now, with the same subnet mask.') | format('<a href="/ui/interfaces/vip">', '</a>') }}</li>
                <li>{{ lang._('If the ISP gives you only one address, read the %ssingle-IP guide%s first. The setup is different.') | format('<a href="' ~ github ~ '/blob/main/net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md" target="_blank" rel="noopener">', '</a>') }}</li>
            </ul>
            <h3>{{ lang._('Set it up') }}</h3>
            <ol>
                <li>{{ lang._('%sAdd a keeper%s on the Keepers tab. Choose the virtual IP, tick Enabled, save and press Apply. The defaults are right for most lines.') | format('<b>', '</b>') }}</li>
                <li>{{ lang._('%sCheck the lease%s on the %sStatus page%s. The master should say "held". A backup says "standby", and that is as it should be.') | format('<b>', '</b>', '<a href="/ui/carpvipdhcp/status">', '</a>') }}</li>
                <li>{{ lang._('%sUse the virtual IP in your NAT%s, under %sFirewall: NAT: Source NAT%s, with the mode set to Hybrid. If the address can change, set "Sync firewall alias" on the keeper and use that alias.') | format('<b>', '</b>', '<a href="/ui/firewall/source_nat">', '</a>') }}</li>
                <li>{{ lang._('%sAdd the second node%s when the first one works. %sHow to do it%s.') | format('<b>', '</b>', '<a href="' ~ github ~ '#getting-started" target="_blank" rel="noopener">', '</a>') }}</li>
            </ol>
            <h3>{{ lang._('More help') }}</h3>
            <p>
                <a href="{{ github }}#getting-started" target="_blank" rel="noopener">{{ lang._('Getting started') }}</a> ·
                <a href="{{ github }}#if-it-does-not-work" target="_blank" rel="noopener">{{ lang._('If it does not work') }}</a> ·
                <a href="{{ github }}/blob/main/net/os-carp-vip-dhcp/docs/single-ip-wan-carp.md" target="_blank" rel="noopener">{{ lang._('Single-IP guide') }}</a> ·
                <a href="{{ github }}/issues" target="_blank" rel="noopener">{{ lang._('Ask a question') }}</a>
            </p>
        </div>
    </div>
</div>

<div id="carpvipdhcpChangeMessage" class="alert alert-info" style="display: none" role="alert">
    {{ lang._('After changing settings, please remember to apply them with the button below.') }}
</div>
{{ partial("layout_partials/base_apply_button", {'data_endpoint': '/api/carpvipdhcp/service/reconfigure', 'data_service_widget': 'carpvipdhcp'}) }}

{{ partial("layout_partials/base_dialog", ['fields': formDialogKeeper, 'id': 'DialogKeeper', 'label': lang._('Edit CARP-VIP DHCP keeper')]) }}
