"""The names by which OPNsense core finds the plugin, and the plugin finds core: directories,
function names, configd actions, page elements. Core can change one without an error anywhere; a
hook is then no longer called, or a button does nothing. A red row says which file of core to
read. It shows that the name is there, not that it works. Needs the core source (OPNSENSE_CORE)."""
# pylint: disable=missing-function-docstring
import os
import re

import pytest


_CORE = os.environ.get("OPNSENSE_CORE", "")
pytestmark = pytest.mark.skipif(not _CORE, reason="needs OPNSENSE_CORE")

_CONTRACT = [
    # core calls our hook scripts from these directories
    ("src/etc/rc.syshook", r'SYSDIR="/usr/local/etc/rc\.syshook\.d"'),
    ("src/etc/devd/carp.conf", r"configctl interface carp \$subsystem \$type"),
    ("src/opnsense/service/conf/actions.d/actions_interface.conf",
     r"(?m)^\[carp\]\ncommand:/usr/local/etc/rc\.syshook carp"),
    # an upgrade from a version with a CARP status hook takes back the demotion it made
    ("src/sbin/carp_service_status", r"/usr/local/etc/rc\.carp_service_status\.d/\*"),
    ("src/sbin/carp_service_status", r'define\("SRV_FAIL_FACTOR", pow\(2, 20\)\)'),
    ("src/opnsense/service/conf/actions.d/actions_interface.conf", r"\[update\.carp\.service_status\]"),
    # core finds these of ours by name
    ("src/etc/inc/plugins.inc", r"/usr/local/etc/inc/plugins\.inc\.d/"),
    ("src/etc/inc/plugins.inc", r"'%s_services'"),
    ("src/etc/inc/config.inc", r"'/usr/local/opnsense/version/core'"),       # ours is beside it
    ("src/etc/inc/plugins.inc", r"'%s_xmlrpc_sync'"),
    ("src/opnsense/mvc/app/library/OPNsense/System/SystemStatus.php", r"glob\(__DIR__ \. '/Status/\*\.php'\)"),
    ("src/opnsense/mvc/app/controllers/OPNsense/Core/Api/DashboardController.php", r"www/js/widgets/Metadata"),
    # what the follow update runs and announces
    ("src/opnsense/scripts/interfaces/reconfigure_vips.php", r"interface_carp_configure"),
    ("src/etc/rc.newwanip", r"plugins_configure\('newwanip', false, \[\$interfaces, \$family\]\)"),
    ("src/etc/inc/plugins.inc.d/dpinger.inc", r"'monitor' => \['dpinger_configure_do"),
    ("src/opnsense/service/conf/actions.d/actions_filter.conf", r"(?m)^\[reload\]$"),
    ("src/opnsense/service/conf/actions.d/actions_template.conf", r"(?m)^\[reload\]$"),
    ("src/etc/inc/system.inc", r"(?m)^function system_routing_configure\("),
    ("src/etc/inc/interfaces.inc", r"(?m)^function link_interface_to_gre\(\$interface, \$update = false, \$family"),
    ("src/etc/inc/interfaces.inc", r"(?m)^function link_interface_to_gif\(\$interface, \$update = false, \$family"),
    ("src/etc/inc/interfaces.inc", r"(?m)^function interfaces_restart_by_device\(\$verbose, \$devices"),
    ("src/etc/inc/config.inc", r"(?m)^function parse_config\("),
    ("src/etc/inc/config.inc", r"(?m)^function write_config\("),
    ("src/etc/inc/util.inc", r"(?m)^function get_real_interface\("),
    ("src/opnsense/mvc/app/library/OPNsense/Core/Config.php", r"public function lock\("),
    ("src/opnsense/mvc/app/library/OPNsense/Core/Config.php", r"public function unlock\("),
    # the keeper finds a DHCP client on its interface by this file
    ("src/etc/inc/interfaces.inc", r"/var/run/dhclient\.\{\$device\}\.pid"),
    # the text our rc.d status prints, as core's service controller reads it
    ("src/opnsense/mvc/app/controllers/OPNsense/Base/ApiMutableServiceControllerBase.php",
     r"strpos\(\$response, 'not running'\).*strpos\(\$response, 'is running'\)"),
    # the pages and the widget
    ("src/opnsense/www/js/opnsense_ui.js", r"(?m)^function updateServiceControlUI\("),
    ("src/opnsense/www/js/opnsense_ui.js", r"(?m)^function stdDialogConfirm\("),
    ("src/opnsense/www/js/opnsense_ui.js", r"\$\.fn\.SimpleActionButton ="),
    ("src/opnsense/www/js/opnsense_bootgrid.js", r"\$\.fn\.UIBootgrid ="),
    ("src/opnsense/www/js/opnsense_bootgrid.js", r'-header" class="bootgrid-header'),
    ("src/opnsense/www/js/opnsense_bootgrid.js", r"actionBar"),
    ("src/opnsense/www/js/widgets/BaseTableWidget.js", r"(?m)^    createTable\(id, options\)"),
    ("src/opnsense/www/js/widgets/BaseTableWidget.js", r"(?m)^    updateTable\(id, data"),
    ("src/opnsense/www/js/widgets/Carp.js", r'class="[^"]*carp-status-icon"'),
    ("src/opnsense/mvc/app/views/layout_partials/base_apply_button.volt", r"reconfigureAct"),
    ("src/opnsense/mvc/app/views/layout_partials/base_dialog.volt", r'id="show_advanced_'),
    ("src/opnsense/mvc/app/views/layout_partials/form_input_tr.volt", r'data-advanced="true"'),
    # the follow update finds these as lists, also when there is only one
    ("src/etc/inc/config.inc", r"function listtags\(\).*'gateway_item'.*'vip'"),
    ("src/opnsense/www/js/opnsense.js", r"(?m)^function ajaxCall\("),
    ("src/opnsense/www/js/opnsense.js", r"(?m)^function ajaxGet\("),
    ("src/opnsense/www/js/widgets/BaseWidget.js", r"(?m)^    async onWidgetTick\("),
    ("src/opnsense/www/js/widgets/BaseWidget.js", r"(?m)^    ajaxCall\("),
    ("src/opnsense/www/js/widgets/BaseWidget.js", r"this\.tickTimeout ="),
    ("src/opnsense/mvc/app/views/layout_partials/base_apply_button.volt", r"data_endpoint"),
    # the banner on the Introduction tab
    ("src/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php", r"'cache_safe' =>"),
    ("src/etc/inc/plugins.inc.d/webgui.inc", r'"\.svg"'),
    # the field names in models of core that the template and the follow update read
    ("src/opnsense/mvc/app/models/OPNsense/Routing/Gateways.xml", r"<disabled type="),
    ("src/opnsense/mvc/app/models/OPNsense/Routing/Gateways.xml", r"<monitor type="),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<subnet_bits type="),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<vhid type="),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<mount>/virtualip</mount>"),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<mode type="),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<subnet type="),
    ("src/opnsense/mvc/app/models/OPNsense/Interfaces/Vip.xml", r"<interface type="),
    ("src/opnsense/mvc/app/models/OPNsense/Routing/Gateways.xml", r"<mount>//OPNsense/Gateways</mount>"),
]


@pytest.mark.parametrize("path, pattern", _CONTRACT, ids=[f"{p.rsplit('/', 1)[-1]}:{r[:30]}" for p, r in _CONTRACT])
def test_core_still_has_what_the_plugin_meets_it_by(path, pattern):
    with open(os.path.join(_CORE, path), encoding="utf-8") as source:
        assert re.search(pattern, source.read(), re.DOTALL), f"{path} no longer has {pattern}"
