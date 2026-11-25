import argparse
import json
import urllib.request

HOST = "http://127.0.0.1:8191"


def post(cmd: dict, timeout: int = 120) -> dict:
    req = urllib.request.Request(
        HOST + "/v1",
        data=json.dumps(cmd).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="https://biztransights.net/wp-login.php?redirect_to=https%3A%2F%2Fbiztransights.net%2Fwp-admin%2F&reauth=1")
    parser.add_argument("--max-timeout", type=int, default=60000)
    parser.add_argument("--out", default="flaresolverr_out.json")
    args = parser.parse_args()

    res = post({"cmd": "request.get", "url": args.url, "maxTimeout": args.max_timeout})
    status = res.get("status")
    print("status:", status)
    if status != "ok":
        print("message:", res.get("message"))
        return

    sol = res["solution"]
    final_url = sol.get("url")
    print("solved URL :", final_url)
    user_agent = sol.get("userAgent")
    print("userAgent  :", user_agent)
    cookies = sol.get("cookies", [])
    print("cookies    :", [(c["name"], (c["value"][:24] + "…") if len(c["value"]) > 24 else c["value"]) for c in cookies])
    for c in cookies:
        if c["name"] == "cf_clearance":
            print(">>> cf_clearance CAPTURED")
    response = sol.get("response")
    print("response len:", len(response) if response else 0)
    if response:
        preview = response[:400].replace("\n", " ")
        print("preview    :", preview)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(response)
        with open(args.out + ".meta.json", "w", encoding="utf-8") as fh:
            json.dump({"status": status, "final_url": final_url, "userAgent": user_agent, "cookies": cookies, "uuid": sol.get("uuid")}, fh, indent=2)


if __name__ == "__main__":
    main()