# Burp to Python Requests

Burp Suite extension that turns HTTP requests into readable, reusable Python [`requests`](https://requests.readthedocs.io/) code.

Right-click a request:

1. **Copy Python template**: start a script with a session, host, and authentication headers (once).
2. **Copy Python request**: add a function for the request, without browser boilerplate (for every action).

Example HTTP request:

```http
GET /search?q=hello&page=2 HTTP/1.1
Host: example.com
```

![Screenshot of Burp Suite UI showing "Copy as request" in right click menu](docs/burp-right-click.png)

Copied template:

```py
import requests

HOST = "https://example.com"

s = requests.Session()
```

Copied request:

```py
def get_search():
    r = s.get(HOST + "/search", params={"q": "hello", "page": "2"})
    assert r.ok, f"{r.status_code}: {r.text}"

    return r.text
```

## ffuf

**Copy ffuf command** exports a Bash command with selected request text replaced by `FUZZ`. Without a selection, it gets put as the hash (ignored) so the same request is sent multiple times.

```bash
ffuf -c -u 'https://example.com/search?q=FUZZ&page=2' -w <(seq 1 10) -ac
```
