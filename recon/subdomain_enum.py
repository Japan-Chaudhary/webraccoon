import requests
import socket
import json
import dns.resolver
import random
import string
import time
from core.scope_filter import filter_in_scope
socket.setdefaulttimeout(3)

def querry_crtsh(domain,retries=3 ,timeout=30):
    headers = {"User-Agent":"Mozilla/5.0"}
    url = f"https://crt.sh/?q={domain}&output=json"
    for attempt in range(1,retries+1):
        try:
            r = requests.get(url,headers=headers,timeout = timeout )
            if r.status_code in (502, 503):
                print(f"[!] crt.sh returned {r.status_code} (attempt {attempt}/{retries}), retrying...")
                time.sleep(5)
                continue

            r.raise_for_status()
            return r.json()

        except requests.exceptions.Timeout:
            print(f"[!] crt.sh timed out (attempt {attempt}/{retries})")
            time.sleep(5)
        except requests.exceptions.RequestException as e:
            print(f"[!] crt.sh error: {e}")
            break
        except ValueError:
            print(f"[!] crt.sh returned invalid JSON")
            break

    print("[!] crt.sh unavailable after all retries - continuing with brute-force only")
    return []

def parse_crtsh_results(raw_data):
    subdomains = set()
    for entry in raw_data:
        name = entry.get("name_value", "")
        for line in name.split("\n"):
            line = line.strip().lower()
            if line and not line.startswith("*."):
                subdomains.add(line)
    return subdomains

def detect_wildcard(domain,resolver):
    random_sub = ''.join(random.choices(string.ascii_lowercase,k=15))
    candidate = f"{random_sub}.{domain}"
    try:
        answer = resolver.resolve(candidate,"A")
        wildcaed_ips = {str(ip) for ip in answer}
        print(f"[!] Wildcard DNS detected on {domain} - fake subdomains resolve to {wildcaed_ips}")
        return wildcaed_ips
    except (dns.resolver.NXDOMAIN,dns.resolver.NoAnswer):
        return None

def bruteforce_subdomains(domain, wordlist_path):
    found = set()
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 3

    wildcard_ips = detect_wildcard(domain,resolver)

    try:
        with open(wordlist_path, "r") as f:
            words = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}")
        return found

    print(f"[*] Checking {len(words)} candidates...")

    for word in words:
        candidate = f"{word}.{domain}"
        try:
            answer = resolver.resolve(candidate, "A")
            result_ips = {str(ip) for ip in answer}

            if wildcard_ips and result_ips.issubset(wildcard_ips):
                continue 

            found.add(candidate)
            print(f"[+] Found: {candidate}")
        except dns.resolver.NXDOMAIN:
            pass
        except dns.resolver.NoAnswer:
            pass
        except dns.exception.Timeout:
            print(f"[!] Timeout checking {candidate}, skipping")
        except Exception as e:
            print(f"[!] Unexpected error on {candidate}: {e}")

    return found 

def enumerate_subdomains(domain, wordlist_path="wordlists/subdomain-small.txt"):
    print(f"[*] Querrying crt.sh for {domain}...")
    raw_crtsh_data = querry_crtsh(domain)
    crtsh_results = parse_crtsh_results(raw_crtsh_data)   
    print(f"[*] crt.sh found {len(crtsh_results)} subdomains")

    print(f"[*] Brute-forcing with wordlist...")
    bruteforce_results = bruteforce_subdomains(domain, wordlist_path)
    print(f"[*] Brute force found {len(bruteforce_results)} subdomains")

    all_subdomains = sorted(crtsh_results | bruteforce_results)
    return all_subdomains

def save_results(subdomains,domain,output_path="output/scans/subdomains.json"):
    data ={"domain":domain, "subdomains":subdomains}
    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"[*] Saved {len(subdomains)} subdomains to {output_path}")

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "nmap.org"
    results = enumerate_subdomains(target)

    in_scope_results = filter_in_scope(results)
    print(f"[*] {len(in_scope_results)} of {len(results)} subdomains are in scope")

    save_results(in_scope_results, target)