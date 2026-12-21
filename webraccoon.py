import requests
import re

s = requests.session()

url = 'http://127.0.0.1:4280'

def get_token(page):
    html = s.get(f"{url}/{page}", timeout=10).text
    return re.search(r"name='user_token' value='(\w+)'",html).group(1)

r = s.post(f"{url}/login.php",timeout=10,data={
    "username" : "admin", "password" : "password",
    "Login": "Login", "user_token": get_token("login.php")
})

if "login.php" in r.url:
    raise SystemExit("Login failed")

s.post(f"{url}/security.php",timeout=10,data={
    "security": "low", "seclev_submit":"Submit",
    "user_token":get_token("security.php")
})

r = s.get(f"{url}/vulnerabilities/sqli/",params={"id":"1","Submit":"Submit"},timeout=10)
print(r.status_code,"First name" in r.text)

for block in re.findall(r"<pre>(.*?)</pre>", r.text, re.S):
    print(re.sub(r"<br\s*/?>", "\n", block))
    print("---")