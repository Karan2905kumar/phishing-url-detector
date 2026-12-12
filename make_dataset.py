"""Builds data/urls.csv so the project runs out of the box.

IMPORTANT: this data is SYNTHETIC. Use it to test the pipeline, then replace
data/urls.csv with a real dataset (see README) before you quote any accuracy.
CSV format: url,label   (label 1 = phishing, 0 = legitimate)
"""
import random
import string
import pandas as pd

random.seed(7)

GOOD_DOMAINS = [
    "google.com", "github.com", "wikipedia.org", "amazon.in", "flipkart.com", "youtube.com",
    "linkedin.com", "stackoverflow.com", "python.org", "microsoft.com", "apple.com",
    "paytm.com", "sbi.co.in", "hdfcbank.com", "icicibank.com", "nptel.ac.in", "prsuniv.ac.in",
    "bbc.co.uk", "nytimes.com", "medium.com", "netflix.com", "instagram.com", "whatsapp.com",
]
GOOD_SUBS = ["", "www.", "mail.", "blog.", "docs.", "support.", "accounts.", "m."]
GOOD_PATHS = [
    "", "/", "/about", "/search?q={w}", "/docs/{w}", "/products/{w}", "/blog/{w}-{w2}",
    "/login", "/signin", "/account/settings", "/help/{w}", "/watch?v={r}", "/in/{w}",
]
WORDS = ["python", "course", "news", "shoes", "laptop", "weather", "cricket", "resume", "notes", "ai"]
BRANDS = ["paypal", "google", "facebook", "microsoft", "apple", "amazon", "netflix", "sbi", "hdfc", "paytm"]
BAD_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "icu", "com", "net", "info", "online"]
BAD_WORDS = ["login", "verify", "secure", "update", "account", "confirm", "signin", "billing", "unlock", "wallet"]


def rnd(n=8):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def good():
    d = random.choice(GOOD_DOMAINS)
    path = random.choice(GOOD_PATHS).format(w=random.choice(WORDS), w2=random.choice(WORDS), r=rnd(11))
    scheme = "https" if random.random() < 0.93 else "http"
    return f"{scheme}://{random.choice(GOOD_SUBS)}{d}{path}"


def bad():
    kind = random.randint(0, 5)
    b, w1, w2 = random.choice(BRANDS), random.choice(BAD_WORDS), random.choice(BAD_WORDS)
    tld = random.choice(BAD_TLDS)
    scheme = "http" if random.random() < 0.6 else "https"
    if kind == 0:   # brand as subdomain of a junk domain
        return f"{scheme}://{b}.{w1}-{rnd(5)}.{tld}/{w2}/index.php?id={rnd(12)}"
    if kind == 1:   # raw IP address
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{b}/{w1}.php?session={rnd(16)}"
    if kind == 2:   # '@' trick
        return f"{scheme}://{b}.com@{rnd(7)}-{w1}.{tld}/{rnd(6)}"
    if kind == 3:   # hyphen-stuffed domain
        return f"{scheme}://{b}-{w1}-{w2}-{rnd(4)}.{tld}/{w1}"
    if kind == 4:   # deep subdomains
        return f"{scheme}://{w1}.{b}.{w2}.{rnd(6)}.{tld}/{rnd(10)}"
    # kind 5: looks fairly normal (hard case)
    return f"{scheme}://{rnd(random.randint(6, 12))}.{tld}/{random.choice(WORDS)}/{rnd(6)}"


def main(n=4000):
    rows = [(good(), 0) for _ in range(n)] + [(bad(), 1) for _ in range(n)]
    random.shuffle(rows)
    pd.DataFrame(rows, columns=["url", "label"]).to_csv("data/urls.csv", index=False)
    print(f"Wrote data/urls.csv with {len(rows)} synthetic rows")


if __name__ == "__main__":
    main()
