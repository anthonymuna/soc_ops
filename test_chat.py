import urllib.request, json, urllib.error
req = urllib.request.Request(
    'http://localhost:8080/api/brain/chat/',
    data=json.dumps({'message': 'test', 'history': []}).encode('utf-8'),
    headers={'Content-Type': 'application/json'}
)
try:
    print(urllib.request.urlopen(req).read().decode('utf-8'))
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode('utf-8'))
except Exception as e:
    print(e)
