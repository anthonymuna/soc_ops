import json, os, urllib.request

req = urllib.request.Request(
    'https://10.101.7.72/v1/chat/completions',
    data=json.dumps({"model": "qwen-military-advisor-q8_0_v2.gguf", "messages": [{"role": "user", "content": "hello"}]}).encode('utf-8'),
    headers={
        'Content-Type': 'application/json',
        'Authorization': f"Bearer {os.getenv('QWEN_API_KEY', '')}"
    }
)
import ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

try:
    print(urllib.request.urlopen(req, context=ctx).read().decode('utf-8'))
except Exception as e:
    print(e)
