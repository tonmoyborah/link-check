"""Static integration checks. Android device testing remains necessary."""
from pathlib import Path
import xml.etree.ElementTree as ET

p = Path('app/src/main/AndroidManifest.xml')
root = ET.parse(p).getroot()
a = '{http://schemas.android.com/apk/res/android}'
tests = []
def check(label, value):
    tests.append((label, bool(value)))
app = root.find('application')
check('application present', app is not None)
check('only internet permission', [p.get(a+'name') for p in root.findall('uses-permission')] == ['android.permission.INTERNET'])
if app is not None:
    activities = app.findall('activity')
    filters = [f for act in activities if act.get(a+'exported') == 'true' for f in act.findall('intent-filter')]
    for action, mime in [('SEND', 'text/*'), ('SEND_MULTIPLE', 'text/*'), ('PROCESS_TEXT', 'text/plain')]:
        check('exported ' + action + ' text target', any(
            any(x.get(a+'name') == 'android.intent.action.' + action for x in f.findall('action')) and
            any(x.get(a+'mimeType') == mime for x in f.findall('data')) and
            any(x.get(a+'name') == 'android.intent.category.DEFAULT' for x in f.findall('category'))
            for f in filters))
    check('no unrestricted MIME share target', not any(
        x.get(a+'mimeType') == '*/*' for f in filters for x in f.findall('data')))
    check('no background services', not app.findall('service'))
    check('no broadcast receivers', not app.findall('receiver'))
    check('no content providers', not app.findall('provider'))
    check('no browser routing', not any(
        x.get(a+'name') == 'android.intent.action.VIEW'
        for f in filters for x in f.findall('action')))
for label, passed in tests:
    if not passed:
        print('FAIL', label)
print('Manifest static checks:', len(tests), 'checks,', sum(not v for _,v in tests), 'failures')
if not all(v for _,v in tests):
    raise SystemExit(1)
