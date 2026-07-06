import os
import re

replacements = {
    'syndicate4-logs-': 'ngao-logs-',
    'syndicate4-ml-alerts': 'ngao-ml-alerts',
    'syndicate4-alerts-': 'ngao-alerts-',
    'syndicate4-es': 'ngao-es',
    'syndicate4-logstash': 'ngao-logstash',
    'syndicate4-kibana': 'ngao-kibana',
    'syndicate4-ml': 'ngao-ml',
    'syndicate4-simulator': 'ngao-simulator',
    'syndicate4-atomic': 'ngao-atomic',
    'syndicate4-filebeat': 'ngao-filebeat',
    'syndicate4-frontend': 'ngao-frontend',
    'syndicate4-django': 'ngao-django',
    'syndicate4-responder': 'ngao-responder',
    'syndicate4-brain': 'ngao-brain',
    'syndicate4-triage': 'ngao-triage',
    'syndicate4_blocklist': 'ngao_soc_blocklist',
    'postgres://syndicate4:changeme@postgres:5432/syndicate4': 'postgres://ngao_soc:changeme@postgres:5432/ngao_soc',
    'syndicate4.settings': 'ngao_api.settings',
    'syndicate4.urls': 'ngao_api.urls',
    'syndicate4.wsgi': 'ngao_api.wsgi',
    '/opt/syndicate4': '/opt/ngao_soc',
    'keys/syndicate4.pem': 'AI_lab.pem',
    'Syndicate4': 'NGAO SOC',
    'syndicate4': 'ngao_soc',
}

files_to_modify = [
    'HANDOFF.md',
    'README.md',
    'create_admin.py',
    'deploy_remote.sh',
    'django_api/apps/alerts/enrichment.py',
    'django_api/apps/auth_app/otp.py',
    'django_api/apps/hunt/baseline.py',
    'django_api/apps/hunt/models.py',
    'django_api/apps/hunt/views.py',
    'django_api/apps/reports/views.py',
    'frontend/src/components/Settings.jsx',
    'frontend/src/components/ThreatHunting.jsx',
    'ngao_brain/main.py',
    'ngao_brain/tools/correlate_agent.py',
    'ngao_brain/tools/execute_action.py',
    'ngao_brain/tools/propose_block.py',
    'ngao_brain/tools/query_alerts.py',
    'ngao_brain/triage.py',
    'pfsense/kvm_setup.md',
    'reset_commands.txt',
    'setup_django.py',
    'test_es.py',
    'test_view.py'
]

for fpath in files_to_modify:
    if os.path.exists(fpath):
        with open(fpath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        for old, new in replacements.items():
            content = content.replace(old, new)
            
        with open(fpath, 'w', encoding='utf-8') as f:
            f.write(content)
        print(f'Modified {fpath}')
    else:
        print(f'File not found: {fpath}')

