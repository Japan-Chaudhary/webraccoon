import fnmatch


def load_scope(scope_path="core/scope.txt"):
    indules=[]
    excludes =[]

    section = "includes"

    with open(scope_path,"r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                if "out-of-scope" in line.lower():
                    section = "excludes"
                elif "in-scope" in line.lower():
                    section = "includes"
                continue
            if section == "includes":
                indules.append(line)
            else:
                excludes.append(line)

    return indules,excludes


def is_in_scope(hostname,includes,excludes):
    for pattern in excludes:
        if fnmatch.fnmatch(hostname,pattern):
            return False
    for pattern in includes:
        if fnmatch.fnmatch(hostname,pattern):
            return True
    return False


def filter_in_scope(hostnames,scope_path="core/scope.txt"):
    includes,excludes = load_scope(scope_path)
    return [h for h in hostnames if is_in_scope(h,includes,excludes)]

if __name__== "__main__":
    test_hosts = ["www.nmap.org", "staging.nmap.org", "evil.com"]
    includes, excludes = load_scope()
    print("DEBUG includes:", repr(includes))
    print("DEBUG excludes:", repr(excludes))
    for h in test_hosts:
        print(h, "->", is_in_scope(h, includes, excludes))