import re
import pandas as pd
from urllib.parse import urlparse
from collections import Counter
import tkinter as tk
from tkinter import scrolledtext, messagebox, ttk

# -------------------- CONFIGURATION --------------------
# Trusted sender domains (whitelist)
TRUSTED_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "company.com", "github.com"}

# Suspicious keywords (urgent language)
URGENT_WORDS = {
    "urgent", "immediate", "verify", "account", "suspended", "unauthorized",
    "click here", "update your", "confirm your", "limited time", "action required"
}

# Suspicious attachment extensions
SUSPICIOUS_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js", ".jar", ".zip", ".rar"}

# Common words for grammar check (simplified)
COMMON_WORDS = {
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "i", "it", "for", "not",
    "on", "with", "he", "as", "you", "do", "at", "this", "but", "his", "by", "from",
    "they", "we", "say", "her", "she", "or", "an", "will", "my", "one", "all", "would",
    "there", "their", "what", "so", "up", "out", "if", "about", "who", "get", "which",
    "go", "me", "when", "make", "can", "like", "time", "no", "just", "him", "know",
    "take", "people", "into", "year", "your", "good", "some", "could", "them", "see",
    "other", "than", "then", "now", "look", "only", "come", "its", "over", "think",
    "also", "back", "after", "use", "two", "how", "our", "work", "first", "well",
    "way", "even", "new", "want", "because", "any", "these", "give", "day", "most",
    "us"
}

# -------------------- ANALYSIS FUNCTIONS --------------------

def extract_links(text):
    """Extract all URLs from email text."""
    url_pattern = r'(https?://[^\s]+|www\.[^\s]+)'
    return re.findall(url_pattern, text)

def is_ip_address(url):
    """Check if URL contains an IP address."""
    parsed = urlparse(url if url.startswith('http') else 'http://' + url)
    hostname = parsed.hostname or ''
    # IPv4 pattern
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    return bool(re.match(ip_pattern, hostname))

def is_shortened(url):
    """Check if URL is from a known URL shortener."""
    shorteners = {'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly'}
    parsed = urlparse(url if url.startswith('http') else 'http://' + url)
    domain = parsed.netloc.lower()
    return any(s in domain for s in shorteners)

def extract_domain_from_url(url):
    """Extract domain from URL."""
    parsed = urlparse(url if url.startswith('http') else 'http://' + url)
    hostname = parsed.hostname or ''
    # Remove www.
    if hostname.startswith('www.'):
        hostname = hostname[4:]
    return hostname.lower()

def extract_sender_domain(sender):
    """Extract domain from sender email address."""
    match = re.search(r'@([\w\.-]+)', sender)
    return match.group(1).lower() if match else None

def grammar_check(text):
    """
    Simple grammar check: count misspelled words and excessive capitalisation.
    Returns score (0-1) where 1 = very poor grammar.
    """
    words = re.findall(r'\b[a-zA-Z]+\b', text)
    if not words:
        return 0.0

    # Check spelling against common words
    misspelled = 0
    upper_count = 0
    for w in words:
        if w.lower() not in COMMON_WORDS:
            misspelled += 1
        if w.isupper() and len(w) > 2:
            upper_count += 1

    misspelled_ratio = misspelled / len(words) if words else 0
    upper_ratio = upper_count / len(words) if words else 0

    # Combine: misspelled + all-caps words indicate poor grammar/urgency
    score = min(1.0, (misspelled_ratio * 0.7 + upper_ratio * 0.3))
    return score

def detect_suspicious_links(links):
    """Analyse links: IP, shortened, misleading domain."""
    score = 0
    details = []
    for link in links:
        if is_ip_address(link):
            score += 0.3
            details.append(f"IP address in link: {link}")
        if is_shortened(link):
            score += 0.2
            details.append(f"Shortened URL: {link}")
    # Check for misleading domain: we'll look for common typos like "rnicrosoft"
    for link in links:
        domain = extract_domain_from_url(link)
        if domain:
            # Check against trusted domains with simple substitution
            for trusted in TRUSTED_DOMAINS:
                if domain != trusted and (domain in trusted or trusted in domain):
                    # Check for visual similarity (e.g., paypal.com vs paypa1.com)
                    if len(set(domain) & set(trusted)) / max(len(domain), len(trusted)) > 0.7:
                        score += 0.2
                        details.append(f"Domain looks similar to trusted: {domain}")
                        break
    return min(1.0, score), details

def detect_urgent_language(text):
    """Count urgent keywords in text."""
    words = text.lower().split()
    found = [w for w in words if w in URGENT_WORDS]
    # Also check for phrases like "click here"
    if re.search(r'click here', text.lower()):
        found.append('click here')
    if re.search(r'action required', text.lower()):
        found.append('action required')
    score = min(1.0, len(found) / 5)  # threshold: 5 triggers full score
    return score, found

def detect_domain_mismatch(sender_domain, links):
    """
    Check if sender domain differs from domains in links.
    Returns score (0-1) and list of mismatches.
    """
    if not sender_domain:
        return 0.0, ["No sender domain found"]
    if not links:
        return 0.0, []
    mismatches = []
    for link in links:
        link_domain = extract_domain_from_url(link)
        if link_domain and link_domain != sender_domain:
            mismatches.append(f"Sender: {sender_domain}, Link: {link_domain}")
    if mismatches:
        score = min(1.0, len(mismatches) / 3)
        return score, mismatches
    return 0.0, []

def detect_attachments(attachments):
    """
    Check for suspicious file extensions.
    Input: list of attachment filenames.
    """
    if not attachments:
        return 0.0, []
    suspicious = [f for f in attachments if any(f.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)]
    if suspicious:
        score = min(1.0, len(suspicious) / 2)
        return score, suspicious
    return 0.0, []

def unknown_sender_score(sender_domain):
    """Score based on whether sender domain is trusted."""
    if not sender_domain:
        return 0.5, ["Sender domain not extractable"]
    if sender_domain in TRUSTED_DOMAINS:
        return 0.0, []
    else:
        return 0.4, [f"Sender domain not in whitelist: {sender_domain}"]

# -------------------- MAIN ANALYSIS --------------------

def analyse_email(email_text, sender="", attachments=None):
    """
    Main function: takes email text, sender (optional), attachments list (optional)
    Returns dict with scores, details, and overall risk.
    """
    if attachments is None:
        attachments = []

    # Extract links from body
    links = extract_links(email_text)

    # 1. Suspicious links
    link_score, link_details = detect_suspicious_links(links)

    # 2. Urgent language
    urgent_score, urgent_words = detect_urgent_language(email_text)

    # 3. Grammar
    grammar_score = grammar_check(email_text)
    grammar_details = [] if grammar_score < 0.3 else ["Poor grammar / excessive caps"]

    # 4. Unknown sender
    sender_domain = extract_sender_domain(sender) if sender else None
    sender_score, sender_details = unknown_sender_score(sender_domain)

    # 5. Domain mismatch
    mismatch_score, mismatch_details = detect_domain_mismatch(sender_domain, links)

    # 6. Attachments
    attach_score, attach_details = detect_attachments(attachments)

    # Total risk score (weighted sum)
    total_score = (link_score * 0.25 +
                   urgent_score * 0.20 +
                   grammar_score * 0.15 +
                   sender_score * 0.15 +
                   mismatch_score * 0.15 +
                   attach_score * 0.10)

    # Determine risk level
    if total_score < 0.3:
        risk = "Low"
    elif total_score < 0.6:
        risk = "Medium"
    else:
        risk = "High"

    # Collect all details
    all_details = (link_details + urgent_words + grammar_details +
                   sender_details + mismatch_details + attach_details)

    return {
        "risk": risk,
        "score": total_score,
        "details": all_details,
        "scores": {
            "links": link_score,
            "urgent": urgent_score,
            "grammar": grammar_score,
            "sender": sender_score,
            "mismatch": mismatch_score,
            "attachments": attach_score
        }
    }

# -------------------- COMMAND-LINE INTERFACE --------------------

def cli():
    print("===== Phishing Email Detector =====")
    sender = input("Sender email (optional, press Enter to skip): ").strip()
    print("Paste the email content (subject + body). End with a line containing 'END':")
    lines = []
    while True:
        line = input()
        if line.strip() == "END":
            break
        lines.append(line)
    email_text = "\n".join(lines)

    attachments_input = input("Attachments (comma separated filenames, optional): ").strip()
    attachments = [a.strip() for a in attachments_input.split(',') if a.strip()] if attachments_input else []

    result = analyse_email(email_text, sender, attachments)

    print("\n" + "="*50)
    print(f"Risk Level: {result['risk']} (Score: {result['score']:.2f})")
    print("Breakdown:")
    for k, v in result['scores'].items():
        print(f"  {k.capitalize()}: {v:.2f}")
    if result['details']:
        print("\nDetails:")
        for d in result['details']:
            print(f"  - {d}")
    else:
        print("\nNo suspicious indicators found.")
    print("="*50)

# -------------------- GUI INTERFACE --------------------

class PhishingDetectorGUI:
    def __init__(self, root):
        self.root = root
        root.title("Phishing Email Detector")
        root.geometry("700x700")
        root.configure(bg="#2b2b2b")

        # Style
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TLabel", background="#2b2b2b", foreground="white", font=("Segoe UI", 10))
        style.configure("TButton", background="#3c3c3c", foreground="white", borderwidth=0)
        style.map("TButton", background=[("active", "#4a4a4a")])

        # Sender
        tk.Label(root, text="Sender Email (optional):", bg="#2b2b2b", fg="white", font=("Segoe UI", 10)).pack(pady=(10,0), anchor="w", padx=10)
        self.sender_entry = tk.Entry(root, width=50, bg="#3c3c3c", fg="white", insertbackground="white")
        self.sender_entry.pack(padx=10, pady=5, fill="x")

        # Email text
        tk.Label(root, text="Email Content (Subject + Body):", bg="#2b2b2b", fg="white", font=("Segoe UI", 10)).pack(anchor="w", padx=10)
        self.text_area = scrolledtext.ScrolledText(root, height=15, bg="#3c3c3c", fg="white", insertbackground="white")
        self.text_area.pack(padx=10, pady=5, fill="both", expand=True)

        # Attachments
        tk.Label(root, text="Attachments (comma separated):", bg="#2b2b2b", fg="white", font=("Segoe UI", 10)).pack(anchor="w", padx=10)
        self.attach_entry = tk.Entry(root, width=50, bg="#3c3c3c", fg="white", insertbackground="white")
        self.attach_entry.pack(padx=10, pady=5, fill="x")

        # Buttons
        btn_frame = tk.Frame(root, bg="#2b2b2b")
        btn_frame.pack(pady=10)
        analyze_btn = ttk.Button(btn_frame, text="Analyze Email", command=self.analyze)
        analyze_btn.pack(side="left", padx=5)
        clear_btn = ttk.Button(btn_frame, text="Clear", command=self.clear)
        clear_btn.pack(side="left", padx=5)

        # Results
        self.result_text = scrolledtext.ScrolledText(root, height=10, bg="#3c3c3c", fg="white", state="disabled", insertbackground="white")
        self.result_text.pack(padx=10, pady=10, fill="both")

    def analyze(self):
        sender = self.sender_entry.get().strip()
        email_text = self.text_area.get("1.0", tk.END).strip()
        attachments_input = self.attach_entry.get().strip()
        attachments = [a.strip() for a in attachments_input.split(',') if a.strip()] if attachments_input else []

        if not email_text:
            messagebox.showwarning("Input Error", "Please enter email content.")
            return

        result = analyse_email(email_text, sender, attachments)

        # Display result
        self.result_text.config(state="normal")
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, f"Risk Level: {result['risk']} (Score: {result['score']:.2f})\n\n")
        self.result_text.insert(tk.END, "Breakdown:\n")
        for k, v in result['scores'].items():
            self.result_text.insert(tk.END, f"  {k.capitalize()}: {v:.2f}\n")
        if result['details']:
            self.result_text.insert(tk.END, "\nDetails:\n")
            for d in result['details']:
                self.result_text.insert(tk.END, f"  - {d}\n")
        else:
            self.result_text.insert(tk.END, "\nNo suspicious indicators found.")
        self.result_text.config(state="disabled")

    def clear(self):
        self.sender_entry.delete(0, tk.END)
        self.text_area.delete("1.0", tk.END)
        self.attach_entry.delete(0, tk.END)
        self.result_text.config(state="normal")
        self.result_text.delete("1.0", tk.END)
        self.result_text.config(state="disabled")

# -------------------- MAIN ENTRY --------------------

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        cli()
    else:
        root = tk.Tk()
        app = PhishingDetectorGUI(root)
        root.mainloop()