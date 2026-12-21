import requests
import socket
import json

def querry_crtsh(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()

    try:
        r = requests.get(url,timeout = 15)
        r.raise_for_status()
        data = r.json()
        for entry in data:
            name = entry.get("name_value","")
            for line in name.strip("\n"):
                line = line.strip().lower()
                if line and not line.startswith("*."):
                    subdomains.add(line)
    except requests.exceptions.RequestException as e:
        print(f"[!] crt.sh query failed: {e}")
    except ValueError:
        print(f"[!] crt.sh returned invalid JSON (might be rate-limited)")

    return subdomains

def bruteforce_subdomains(domain,wordlist_path):
    found = set()

    try:
        with open(wordlist_path, "r") as f:
            words = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}")
        return found
    for word in words:
        candidate = f"{word}.{domain}"
        try:
            socket.gethostbyname(candidate)
            found.add(candidate)
            print(f"[+] Found: {candidate}")
        except socket.gaierror:
            pass
    return found

def enumerate_subdomains(domain,wordlist_path="wordlists/directory-list-2.3-small.txt"):
    print(f"[*] Querrying crt.sh for {domain}...")
    crtsh_results = querry_crtsh(domain)
    print(f"[*] crt.sh found {len(crtsh_results)} subdomains")

    print(f"[*] Brute-forcing with wordlist...")
    bruteforce_results = bruteforce_subdomains(domain,wordlist_path)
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
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    results = enumerate_subdomains(target)
    save_results(results,target)