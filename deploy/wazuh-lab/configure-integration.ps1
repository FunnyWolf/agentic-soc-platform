$ErrorActionPreference = 'Stop'

$manager = 'wazuh-manager'
$python = @'
from pathlib import Path
from xml.sax.saxutils import escape
import os

path = Path("/var/ossec/etc/ossec.conf")
text = path.read_text(encoding="utf-8")
if "<name>custom-asp</name>" not in text:
    hook_url = escape(os.environ.get(
        "ASP_WEBHOOK_URL",
        "http://asp-web:8000/api/webhook/wazuh/?direct=true",
    ), {'"': "&quot;"})
    integration = f"""
<ossec_config>
  <integration>
    <name>custom-asp</name>
    <hook_url>{hook_url}</hook_url>
    <level>3</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
"""
    path.write_text(text.rstrip() + "\n" + integration, encoding="utf-8")
'@
$pythonB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($python))

docker exec $manager python3 -c "import os,sys; sys.exit(0 if os.environ.get('WEBHOOK_SHARED_SECRET','').strip() else 1)"
if ($LASTEXITCODE -ne 0) {
    throw 'Wazuh Manager does not have WEBHOOK_SHARED_SECRET configured. Restart it with deploy/asp-compose/.env.'
}

docker exec $manager python3 -c "import base64; exec(base64.b64decode('$pythonB64'))"
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to configure the custom ASP integration in Wazuh Manager.'
}

docker exec $manager cp /opt/asp/custom-asp.py /var/ossec/integrations/custom-asp
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to install the ASP integration script in Wazuh Manager.'
}

docker exec $manager chown root:wazuh /var/ossec/integrations/custom-asp
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to set ownership on the ASP integration script.'
}

docker exec $manager chmod 750 /var/ossec/integrations/custom-asp
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to set permissions on the ASP integration script.'
}

docker exec $manager /var/ossec/bin/wazuh-control restart
if ($LASTEXITCODE -ne 0) {
    throw 'Wazuh Manager failed to restart after configuring the ASP integration.'
}

Write-Output 'Configured Wazuh custom integration for ASP.'
