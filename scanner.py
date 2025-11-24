import argparse
import sys
import requests
from bs4 import BeautifulSoup
from payload_generator import PayloadGenerator
import concurrent.futures


def detect_reflection(response_text, payload):
    """Check if payload is reflected in response"""
    return payload in response_text


def auto_detect_context(response_text, payload):
    """
    Try to figure out where the payload ended up in the HTML.
    Not perfect but works for basic cases.
    """
    try:
        soup = BeautifulSoup(response_text, "html.parser")
    except:
        return "unknown"
    
    # check tag names and attributes
    for tag in soup.find_all():
        if payload in tag.name:
            return "attribute_name"
        
        for attr_name, attr_val in tag.attrs.items():
            if isinstance(attr_name, str) and payload in attr_name:
                return "attribute_name"
            if isinstance(attr_val, str) and payload in attr_val:
                return "attribute_value"
    
    # check text content
    if payload in soup.get_text():
        return "text_node"
    
    return "unknown"


def scan(url, params, method, generator, contexts, use_json=False, 
         headers=None, cookies=None, auth=None, max_workers=4):
    """
    Main scanning function. Tests each context in parallel.
    """
    findings = []
    headers = headers or {}
    cookies = cookies or {}
    
    def worker(ctx):
        # generate payload for this context
        payload = getattr(generator, ctx)()
        
        # inject into all params
        data = {k: payload for k in params}
        
        try:
            if method.upper() == "GET":
                resp = requests.get(url, params=data, headers=headers, 
                                  cookies=cookies, auth=auth, timeout=10)
            else:
                if use_json:
                    resp = requests.post(url, json=data, headers=headers,
                                       cookies=cookies, auth=auth, timeout=10)
                else:
                    resp = requests.post(url, data=data, headers=headers,
                                       cookies=cookies, auth=auth, timeout=10)
        except Exception as e:
            print(f"[!] Error testing {ctx}: {e}", file=sys.stderr)
            return None
        
        # check if reflected
        if detect_reflection(resp.text, payload):
            detected_ctx = auto_detect_context(resp.text, payload)
            return {
                "context": detected_ctx or ctx,
                "payload": payload,
                "url": resp.url
            }
        return None
    
    # run in parallel
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(worker, ctx): ctx for ctx in contexts}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                findings.append(result)
    
    return findings


def main():
    parser = argparse.ArgumentParser(description="Reflected XSS scanner")
    parser.add_argument("url", help="Target URL")
    parser.add_argument("-p", "--params", nargs="*", default=[], 
                       help="Parameters as key=value")
    parser.add_argument("-m", "--method", choices=["GET", "POST"], 
                       default="GET", help="HTTP method")
    parser.add_argument("-c", "--contexts", nargs="+", 
                       default=["attribute_name", "attribute_value", "text_node"],
                       help="Contexts to test")
    parser.add_argument("--no-random", action="store_true",
                       help="Disable payload randomization")
    parser.add_argument("--json", action="store_true",
                       help="Send POST data as JSON")
    parser.add_argument("--header", action="append", default=[],
                       help="Custom header (Key:Value)")
    parser.add_argument("--cookie", action="append", default=[],
                       help="Cookie (Key=Value)")
    parser.add_argument("--auth", help="Basic auth (user:pass)")
    parser.add_argument("--threads", type=int, default=4,
                       help="Number of threads")
    
    args = parser.parse_args()
    
    # parse params
    param_dict = {}
    for item in args.params:
        if "=" in item:
            k, v = item.split("=", 1)
            param_dict[k] = v
    
    # parse headers
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    
    # parse cookies
    cookies = {}
    for c in args.cookie:
        if "=" in c:
            k, v = c.split("=", 1)
            cookies[k.strip()] = v.strip()
    
    # parse auth
    auth = None
    if args.auth and ":" in args.auth:
        user, pwd = args.auth.split(":", 1)
        auth = (user, pwd)
    
    generator = PayloadGenerator(randomize=not args.no_random)
    
    findings = scan(
        args.url,
        param_dict,
        args.method,
        generator,
        args.contexts,
        use_json=args.json,
        headers=headers,
        cookies=cookies,
        auth=auth,
        max_workers=args.threads
    )
    
    if findings:
        print("\n=== Reflected XSS Scan Report ===")
        for f in findings:
            print(f"Context: {f['context']}")
            print(f"Payload: {f['payload']}")
            print(f"URL: {f['url']}")
            print("---")
    else:
        print("[+] No reflections found")


if __name__ == "__main__":
    main()
