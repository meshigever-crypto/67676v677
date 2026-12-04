# language: Python 3.11, file: client_example.py
# minimal stdlib client: authenticate, then heartbeat
import json
import urllib.error
import urllib.request

BASE_URL = "http://127.0.0.1:8080"
USERNAME = "demo"
PASSWORD = "demo123"
HWID = "machine-fingerprint-here"


def post(path: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        BASE_URL + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def main() -> None:
    status, body = post(
        "/api/auth", {"username": USERNAME, "password": PASSWORD, "hwid": HWID}
    )
    print("auth:", status, body)
    if not body.get("ok"):
        return

    status, body = post("/api/heartbeat", {"token": body["token"]})
    print("heartbeat:", status, body)


if __name__ == "__main__":
    main()
