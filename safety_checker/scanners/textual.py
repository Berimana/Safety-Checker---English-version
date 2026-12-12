"""Text, web pages (HTML), SVG drawings and emails.

Looks for scams written for humans (fake parcels, fake tax refunds, "Hi Mum"
messages...), fake login pages, dangerous links, and code hidden in pages.
Phrases are checked in English and French.
"""

from __future__ import annotations

import email
import ipaddress
import re
from email import policy
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..report import Level

SRC = "Web page, email & scam check"

# --------------------------------------------------------------------------- links

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "lnkd.in",
    "qrco.de", "urlz.fr", "shorturl.fr", "v.gd", "x.co", "y2u.be",
}
CONFUSING_TLDS = {"zip", "mov"}
CHEAP_TLDS = {"top", "xyz", "click", "icu", "cfd", "sbs", "rest", "monster", "buzz",
              "cyou", "bond", "lol", "quest", "support", "live", "online", "site", "shop",
              "info", "work", "gq", "tk", "ml", "cf", "ga"}
RISKY_DOWNLOAD = re.compile(r"\.(exe|scr|msi|apk|js|jse|vbs|hta|bat|cmd|ps1|lnk|jar|cpl|wsf)$", re.I)
ARCHIVE_DOWNLOAD = re.compile(r"\.(iso|img|dmg|pkg|zip|rar|7z)$", re.I)
# services that legitimately wrap another address (web archives, mail link protection)
WRAPPERS = ("web.archive.org", "archive.org", "archive.ph", "archive.today", "google.com",
            "safelinks.protection.outlook.com", "urldefense.com", "l.facebook.com")

# brand keyword -> official domains (a link mentioning the brand elsewhere is suspicious)
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.fr", "paypal.me", "paypalobjects.com"),
    "amazon": ("amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es",
               "amazon.it", "amazon.ca", "amazonaws.com", "media-amazon.com"),
    "apple": ("apple.com", "icloud.com"), "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com",
                  "outlook.com", "sharepoint.com", "office365.com", "windows.net"),
    "outlook": ("outlook.com", "live.com", "office.com", "microsoft.com"),
    "office365": ("office.com", "microsoft.com", "office365.com"),
    "google": ("google.com", "google.fr", "gmail.com", "googleusercontent.com", "goo.gl",
               "youtube.com", "gstatic.com", "googleapis.com"),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "fb.com", "fb.me"),
    "instagram": ("instagram.com",), "whatsapp": ("whatsapp.com", "wa.me"),
    "ameli": ("ameli.fr",), "impots": ("impots.gouv.fr",), "antai": ("antai.gouv.fr",),
    "laposte": ("laposte.fr", "laposte.net", "labanquepostale.fr"),
    "colissimo": ("colissimo.fr", "laposte.fr"), "chronopost": ("chronopost.fr",),
    "mondialrelay": ("mondialrelay.fr", "mondialrelay.com"), "dhl": ("dhl.com", "dhl.fr", "dhl.de"),
    "fedex": ("fedex.com",), "ups": ("ups.com",), "dpd": ("dpd.fr", "dpd.com"),
    "labanquepostale": ("labanquepostale.fr",), "creditagricole": ("credit-agricole.fr",),
    "bnpparibas": ("bnpparibas", "bnpparibas.fr", "bnpparibas.com", "mabanque.bnpparibas"),
    "societegenerale": ("societegenerale.fr", "sg.fr"), "caf": ("caf.fr",),
    "franceconnect": ("franceconnect.gouv.fr",), "moncompteformation": ("moncompteformation.gouv.fr",),
    "edf": ("edf.fr",), "orange": ("orange.fr", "orange.com"), "sfr": ("sfr.fr",),
    "bouygues": ("bouyguestelecom.fr", "bouygues.com"), "vinted": ("vinted.fr", "vinted.com"),
    "leboncoin": ("leboncoin.fr",), "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",), "wetransfer": ("wetransfer.com", "we.tl"),
    "binance": ("binance.com",), "coinbase": ("coinbase.com",),
}

BRAND_NAMES = {
    "paypal": "PayPal", "icloud": "iCloud", "office365": "Office 365", "ameli": "Ameli (Assurance Maladie)",
    "impots": "the French tax office (impots.gouv.fr)", "antai": "ANTAI (traffic fines)",
    "laposte": "La Poste", "labanquepostale": "La Banque Postale", "creditagricole": "Crédit Agricole",
    "bnpparibas": "BNP Paribas", "societegenerale": "Société Générale", "caf": "the CAF",
    "franceconnect": "FranceConnect", "moncompteformation": "Mon Compte Formation (CPF)",
    "edf": "EDF", "sfr": "SFR", "dhl": "DHL", "ups": "UPS", "dpd": "DPD", "mondialrelay": "Mondial Relay",
    "fedex": "FedEx", "whatsapp": "WhatsApp", "docusign": "DocuSign", "wetransfer": "WeTransfer",
    "leboncoin": "Leboncoin",
}


def brand_name(brand: str) -> str:
    return BRAND_NAMES.get(brand, brand.capitalize())


URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]{3,500}", re.I)


def _host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _normalize_lookalike(host: str) -> str:
    return (host.replace("rn", "m").replace("vv", "w").replace("0", "o")
            .replace("1", "l").replace("3", "e").replace("5", "s").replace("-", "")
            .replace("ı", "i"))


# Brand names that are also everyday words: only an exact match counts, and
# the result is "caution" rather than "danger" (orange-county.com is not Orange).
COMMON_WORD_BRANDS = {"apple", "orange", "caf", "edf", "sfr", "ups", "dpd", "dhl",
                      "antai", "impots", "ameli", "outlook", "google"}


def _strip_accents(s: str) -> str:
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def impersonated_brand(host: str) -> str | None:
    """Return the brand a web address pretends to be, or None."""
    host = host.lower().strip(".")
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    for brand, official in BRANDS.items():
        if any(_host_matches(host, d) for d in official):
            continue
        if brand in tokens:
            return brand
        if brand in COMMON_WORD_BRANDS:
            continue
        for t in tokens:
            look = _normalize_lookalike(t)
            if look == brand or (len(t) > len(brand) and
                                 (t.startswith(brand) or t.endswith(brand) or
                                  look.startswith(brand) or look.endswith(brand))):
                return brand   # paypa1.com, paypalsecure.net, secure-rnicrosoft.com
    return None


def brand_in_name(display: str) -> str | None:
    """Brand mentioned in a sender's display name ("PayPal Service")."""
    words = re.findall(r"[a-z0-9]+", _strip_accents(display.lower()))
    joined = "".join(words)
    for brand in BRANDS:
        if brand in words or (brand not in COMMON_WORD_BRANDS and brand in joined):
            return brand
    return None


def analyse_url(url: str) -> list[tuple[Level, str]]:
    """Return a list of (level, plain-language reason) for one link."""
    reasons: list[tuple[Level, str]] = []
    u = url.strip().strip(".,;")
    if u.lower().startswith("www."):
        u = "http://" + u
    if u.lower().startswith("javascript:"):
        return [(Level.WARNING, "a link that runs code instead of opening a page")]
    try:
        parts = urlsplit(u)
    except ValueError:
        return reasons
    remote_file = parts.scheme.lower() == "smb" or u.startswith("\\\\") or (
        parts.scheme.lower() == "file" and parts.netloc not in ("", "localhost"))
    if remote_file:
        return [(Level.DANGER, "a link that opens a file on a remote computer")]
    if parts.scheme.lower() == "file":
        return reasons  # a link to a file on this computer (e.g. offline documentation)
    host = (parts.hostname or "").lower()
    if not host:
        return reasons
    if "@" in parts.netloc:
        reasons.append((Level.WARNING, "a link disguised with an \"@\" sign to hide where it really goes"))
    try:
        ipaddress.ip_address(host)
        reasons.append((Level.WARNING, "a link to a raw internet number instead of a website name"))
    except ValueError:
        pass
    if "xn--" in host:
        reasons.append((Level.WARNING, "a website name using look-alike foreign letters"))
    if host in SHORTENERS:
        reasons.append((Level.NOTICE, "a shortened link that hides its real destination"))
    tld = host.rsplit(".", 1)[-1]
    if tld in CONFUSING_TLDS:
        reasons.append((Level.WARNING, f"a website ending in \".{tld}\", which looks like a file name"))
    brand = impersonated_brand(host)
    if brand:
        level = Level.WARNING if brand in COMMON_WORD_BRANDS else Level.DANGER
        reasons.append((level, f"a website pretending to be {brand_name(brand)} ({host})"))
    if RISKY_DOWNLOAD.search(parts.path or ""):
        reasons.append((Level.WARNING, "a link that downloads a program"))
    elif ARCHIVE_DOWNLOAD.search(parts.path or ""):
        reasons.append((Level.NOTICE, "a link that downloads an archive or disk image"))
    if tld in CHEAP_TLDS and not reasons:
        reasons.append((Level.INFO, f"a website with an uncommon ending (.{tld})"))
    return reasons


def check_urls(ctx, urls, context_text: str, source: str = SRC, where: str = "") -> int:
    """Report suspicious links. Returns a suspicion score used by the scam check."""
    seen, worst, notes = set(), Level.INFO, []
    score = 0
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        for level, reason in analyse_url(url):
            notes.append((level, reason, url))
            worst = max(worst, level)
            score += {Level.DANGER: 3, Level.WARNING: 2, Level.NOTICE: 1}.get(level, 0)
    if not notes:
        return 0
    where = f" {where}" if where else ""
    listing = "\n".join(f"- {r}: {u[:200]}" for _, r, u in notes[:15])
    reasons = sorted({r for lvl, r, _ in notes if lvl >= Level.NOTICE})
    if worst >= Level.DANGER:
        ctx.add(Level.DANGER, f"Dangerous link{where}",
                "This file contains " + "; ".join(reasons[:3]) + ". Do not click it: fake "
                "websites copy real ones to steal passwords and bank details.", source, listing)
    elif worst >= Level.WARNING:
        ctx.add(Level.WARNING, f"Suspicious link{where}",
                "This file contains " + "; ".join(reasons[:3]) + ". Do not click unless you "
                "are sure where it leads.", source, listing)
    elif worst >= Level.NOTICE:
        ctx.add(Level.NOTICE, f"Link with a hidden destination{where}",
                "This file contains " + "; ".join(reasons[:3]) + ". Such links are often "
                "harmless but can hide fake websites.", source, listing)
    else:
        ctx.add(Level.INFO, f"Unusual web address{where}",
                "; ".join(r for _, r, _ in notes[:3]).capitalize() + ".", source, listing)
    return score


# --------------------------------------------------------------------------- scams

SCAM_SIGNS: dict[str, tuple[str, int, list[str]]] = {
    # key: (plain-language description, weight, phrases)
    "urgency": ("it tries to rush you", 1, [
        r"\burgent\b", r"immediately", r"within (24|48|72) ?h", r"last (warning|reminder|notice)",
        r"final notice", r"act now", r"expires? today", r"will be (suspended|closed|blocked|deleted)",
        r"imm[ée]diatement", r"sous (24|48|72) ?h", r"dernier (avis|rappel)", r"derni[èe]re relance",
        r"sera (suspendu|bloqu[ée]|ferm[ée]|supprim[ée])", r"sans d[ée]lai", r"au plus vite"]),
    "credentials": ("it asks for your password, card or bank details", 1, [
        r"verify your (account|identity)", r"confirm your (identity|details|information|account)",
        r"update (your )?(payment|billing|card)", r"(enter|provide) your (card|password|pin)",
        r"bank details", r"card number", r"security code", r"\bcvv\b", r"one[- ]time code",
        r"v[ée]rifie[rz] votre (compte|identit[ée])", r"confirme[rz] vos (informations|coordonn[ée]es)",
        r"mettre? [àa] jour vos (informations|coordonn[ée]es)", r"coordonn[ée]es bancaires",
        r"num[ée]ro de carte", r"carte bancaire", r"\brib\b", r"mot de passe", r"code (de )?(v[ée]rification|confidentiel)",
        r"cryptogramme"]),
    "parcel": ("it talks about a parcel or delivery fee", 1, [
        r"your (parcel|package|shipment)", r"could not be delivered", r"delivery (fee|attempt)",
        r"customs (fee|duty|charges)", r"redelivery", r"votre colis", r"frais de (livraison|douane|port)",
        r"n'a pas pu [êe]tre (livr|distribu)", r"r[ée]exp[ée]dition", r"avis de passage"]),
    "money": ("it promises money, a prize or a refund", 1, [
        r"you (have )?won", r"congratulations", r"lottery", r"(unclaimed|your) inheritance", r"inheritance (fund|claim|of \$)", r"\brefund\b",
        r"cash prize", r"claim your", r"double your money", r"investment opportunity",
        r"vous avez (gagn[ée]|[ée]t[ée] s[ée]lectionn[ée])", r"f[ée]licitations", r"(un|votre) h[ée]ritage",
        r"remboursement", r"trop[- ]per[çc]u", r"loterie", r"gain de", r"rendement garanti"]),
    "authority": ("it pretends to come from a bank, tax office or health insurance", 1, [
        r"tax (office|refund)", r"\bhmrc\b", r"\birs\b", r"social security", r"health insurance",
        r"\bameli\b", r"carte vitale", r"assurance maladie", r"\bimp[ôo]ts\b", r"\bantai\b",
        r"amende", r"\bcpf\b", r"mon compte formation", r"crit'?air", r"gendarmerie", r"police nationale"]),
    "tech_support": ("it claims your computer or phone is infected", 2, [
        r"your (computer|pc|device|phone) (is|has been) (infected|hacked|locked|compromised)",
        r"virus (detected|found)", r"call (microsoft|apple) support", r"(microsoft|apple) technician",
        r"votre (ordinateur|appareil|t[ée]l[ée]phone) (est|a [ée]t[ée]) (infect|bloqu|pirat)",
        r"appelez (le )?support", r"assistance technique (microsoft|apple)"]),
    "blackmail": ("it threatens you or claims to have filmed you", 2, [
        r"i (have )?(hacked|recorded)", r"your webcam", r"intimate (video|photos)",
        r"pay (me )?in bitcoin", r"bitcoin (wallet|address)", r"j'ai (pirat[ée]|enregistr[ée])",
        r"votre webcam", r"vid[ée]o (compromettante|intime)", r"payer en bitcoin"]),
    "gift_cards": ("it asks for payment with gift cards or coupons", 2, [
        r"gift ?cards?", r"itunes card", r"google play card", r"steam card", r"carte[s]? cadeaux?",
        r"(carte|coupon|recharge|ticket)s? pcs\b", r"\bpcs (mastercard|card)", r"transcash", r"neosurf", r"paysafecard", r"coupons? recharge"]),
    "family": ("it pretends to be a family member with a new number", 2, [
        r"hi (mum|mom|dad)", r"this is my new number", r"lost my phone", r"broke my phone",
        r"coucou (maman|papa)", r"(mon|c'est mon) nouveau num[ée]ro", r"j'ai (perdu|cass[ée]) mon t[ée]l[ée]phone"]),
}

CLICKFIX_CMD = re.compile(r"\b(powershell|pwsh|mshta|cmd(\.exe)?|curl|bash|osascript)\b", re.I)
CLICKFIX_HOW = re.compile(
    r"(win(dows)?\s*(key)?\s*\+\s*r|windows key|ctrl\s*\+\s*v|cmd\s*\+\s*(space|v)|press\s+win|"
    r"open (the )?(run|terminal)|paste (it|the command|this)|touche windows|collez|coller la commande|"
    r"ouvrez le terminal|verify you are (a )?human|i'?m not a robot|je ne suis pas un robot)", re.I)


SCAM_WINDOW = 2000          # scam signs must appear close together (scam messages are short)
TEXT_LIMIT = 2_000_000      # wording and link checks read the first 2 million characters


def _best_window(text: str) -> dict[str, tuple[str, int, str]]:
    """Find the passage of ~2000 characters with the most scam signs, so a long
    manual or changelog that happens to contain scattered words is not flagged."""
    matches = []
    for key, (desc, weight, patterns) in SCAM_SIGNS.items():
        for p in patterns:
            for m in re.finditer(p, text):
                matches.append((m.start(), key, m.group(0)))
                if len(matches) > 5000:
                    break
    matches.sort()
    best: dict[str, tuple[str, int, str]] = {}
    best_score = 0
    j = 0
    for i in range(len(matches)):
        while matches[i][0] - matches[j][0] > SCAM_WINDOW:
            j += 1
        window: dict[str, tuple[str, int, str]] = {}
        for pos, key, found in matches[j:i + 1]:
            desc, weight, _ = SCAM_SIGNS[key]
            window.setdefault(key, (desc, weight, found))
        score = sum(w for _, w, _ in window.values())
        if score > best_score:
            best, best_score = window, score
    return best


def check_scam_text(ctx, text: str, link_score: int, source: str = SRC) -> None:
    text = text[:TEXT_LIMIT]
    low = text.lower()

    cmd_pos = [m.start() for m in CLICKFIX_CMD.finditer(text)][:500]
    how_pos = [m.start() for m in CLICKFIX_HOW.finditer(text)][:500]
    if any(abs(a - b) < 1500 for a in cmd_pos for b in how_pos):
        ctx.add(Level.DANGER, "It asks you to paste a command into your computer",
                "The text tells you to open a command window and paste something into it. "
                "No real company, website or \"robot check\" ever asks this. It is a scam "
                "that installs viruses.", source)

    hits = _best_window(low)
    if not hits:
        return
    score = sum(w for _, w, _ in hits.values())
    signs = [d for d, _, _ in hits.values()]
    tech = "Matched phrases: " + ", ".join(f"\"{m}\"" for _, _, m in hits.values())
    sign_text = "; ".join(signs)
    if score >= 3 or (score >= 2 and link_score >= 2):
        ctx.add(Level.DANGER, "This looks like a scam message",
                f"Several classic scam signs were found: {sign_text}. Real banks, "
                "administrations and companies never ask for passwords, card numbers or "
                "payments like this.", source, tech)
    elif score >= 2:
        ctx.add(Level.WARNING, "This message has signs of a scam",
                f"Signs found: {sign_text}. Be very careful. If in doubt, contact the company "
                "using the phone number or website you already know, not the ones in the message.",
                source, tech)
    elif link_score >= 1:
        ctx.add(Level.NOTICE, "This message contains a common scam phrase",
                f"It {sign_text.removeprefix('it ')}. That alone is not proof of a scam, but "
                "stay careful with its links.", source, tech)


# --------------------------------------------------------------------------- HTML

class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[str] = []
        self.password_fields = 0
        self.card_fields = 0
        self.links: list[tuple[str, str]] = []      # (href, visible text)
        self.urls: list[str] = []
        self.scripts: list[str] = []
        self.meta_refresh: list[str] = []
        self.hidden_iframes = 0
        self.event_handlers = 0
        self.text_parts: list[str] = []
        self._in_script = False
        self._in_style = False
        self._a_href: str | None = None
        self._a_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if any(k.startswith("on") for k in a):
            self.event_handlers += 1
        for key in ("href", "src", "action", "data", "xlink:href"):
            if a.get(key, "").lower().startswith(("http", "//", "www.", "javascript:", "file:")):
                self.urls.append(a[key])
        if tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input":
            kind = a.get("type", "").lower()
            label = " ".join(a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete")).lower()
            if kind == "password":
                self.password_fields += 1
            if re.search(r"card|cvv|cvc|cc-?num|iban|expir|carte|cryptogramme", label):
                self.card_fields += 1
        elif tag == "a":
            self._a_href, self._a_text = a.get("href", ""), []
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts.append(f"(external script: {a['src']})")
        elif tag == "style":
            self._in_style = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if a.get("width") in ("0", "1") or a.get("height") in ("0", "1") \
                    or "display:none" in style or "visibility:hidden" in style:
                self.hidden_iframes += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "a" and self._a_href is not None:
            self.links.append((self._a_href, " ".join(self._a_text).strip()))
            self._a_href = None

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)
        elif not self._in_style:
            self.text_parts.append(data)
            if self._a_href is not None:
                self._a_text.append(data)

    @property
    def visible_text(self) -> str:
        return re.sub(r"\s+", " ", " ".join(self.text_parts))


OBFUSCATION = re.compile(
    r"(eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode|function\s*\(p,a,c,k,e)|"
    r"document\.write\s*\(\s*(unescape|atob)|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){30,}|"
    r"String\.fromCharCode\((\s*\d+\s*,){40,})", re.I)
SMUGGLING = re.compile(r"(msSaveOrOpenBlob|createObjectURL)", re.I)
REDIRECT = re.compile(r"(window\.)?location(\.href)?\s*=|location\.replace\(|window\.open\(", re.I)
LONG_B64 = re.compile(r"[A-Za-z0-9+/]{3000,}={0,2}")


def check_html(ctx, html: str, source: str = SRC, where: str = "") -> int:
    html = html[:TEXT_LIMIT * 2]
    page = _Page()
    try:
        page.feed(html)
        page.close()
    except Exception:
        pass
    script = "\n".join(page.scripts)

    # fake login / payment page
    external_forms = [f for f in page.forms if f.lower().startswith(("http", "//"))]
    if page.password_fields or page.card_fields:
        what = "password" if page.password_fields else "card or bank details"
        if external_forms or SMUGGLING.search(script) or "fetch(" in script or "XMLHttpRequest" in script:
            ctx.add(Level.DANGER, f"A fake login page{where}",
                    f"This page asks for your {what} and sends it to a website on the internet. "
                    "Login pages sent as attachments are almost always used to steal passwords.",
                    source, "Form targets: " + ", ".join(external_forms[:5]))
        else:
            ctx.add(Level.WARNING, f"This page asks for your {'password' if page.password_fields else 'card details'}{where}",
                    "Never type a password or card number into a page you received by "
                    "email or download. Go to the real website yourself instead.", source)

    if SMUGGLING.search(script) and (LONG_B64.search(script) or "atob(" in script):
        ctx.add(Level.DANGER, f"The page secretly builds and downloads a file{where}",
                "This page contains a hidden file that it creates and downloads when opened "
                "(\"HTML smuggling\"). Attackers use this to deliver viruses past email filters.",
                source)
    elif OBFUSCATION.search(script):
        ctx.add(Level.WARNING, f"The page contains disguised code{where}",
                "The code in this page is deliberately scrambled to hide what it does. "
                "Honest web pages rarely need to do this.", source,
                OBFUSCATION.search(script).group(0)[:200])
    elif script.strip():
        ctx.add(Level.INFO, "The page contains code (JavaScript)",
                "Most web pages contain code; this alone is normal.", source)

    for content in page.meta_refresh:
        m = re.search(r"url\s*=\s*['\"]?([^'\" >]+)", content, re.I)
        if m and m.group(1).lower().startswith(("http", "//")):
            ctx.add(Level.WARNING, f"The page automatically sends you to another website{where}",
                    "As soon as it opens, this page redirects to a website on the internet. "
                    "Phishing attachments often do this to reach a fake login page.", source,
                    f"Redirect target: {m.group(1)[:200]}")
            page.urls.append(m.group(1))
    if REDIRECT.search(script) and not page.meta_refresh:
        ctx.add(Level.INFO, "The page can send you to another website",
                "The page's code can open another web address.", source)
    if page.hidden_iframes:
        ctx.add(Level.WARNING, f"The page loads an invisible website{where}",
                "This page contains a hidden frame that silently loads another website.", source)

    # link text that lies: <a href="evil.com">https://www.paypal.com</a>
    for href, text in page.links:
        shown = URL_IN_TEXT.search(text or "")
        if not shown or not href.lower().startswith("http"):
            continue
        shown_host = (urlsplit(shown.group(0) if "://" in shown.group(0) else "http://" + shown.group(0)).hostname or "").lower()
        real_host = (urlsplit(href).hostname or "").lower()
        if any(_host_matches(real_host, w) for w in WRAPPERS) and shown_host in href.lower():
            continue
        if shown_host and real_host and not (_host_matches(real_host, shown_host.removeprefix("www."))
                                             or _host_matches(shown_host, real_host.removeprefix("www."))):
            ctx.add(Level.DANGER, f"A link that lies about where it goes{where}",
                    f"The link shows \"{shown_host}\" but really leads to \"{real_host}\". "
                    "This is a classic phishing trick.", source, f"href={href[:200]}")
            break

    urls = page.urls + [h for h, _ in page.links if h]
    urls += URL_IN_TEXT.findall(page.visible_text)
    link_score = check_urls(ctx, urls, page.visible_text, source, where)
    check_scam_text(ctx, page.visible_text + "\n" + script[:20000], link_score, source)
    return link_score


# --------------------------------------------------------------------------- SVG

def check_svg(ctx, text: str) -> None:
    low = text.lower()
    has_script = "<script" in low or re.search(r"\son\w+\s*=", low) or "javascript:" in low
    if has_script and re.search(r"location|window\.open|atob|eval|fetch|document\.write|"
                                r"createobjecturl|innerhtml", low):
        ctx.add(Level.DANGER, "A drawing (SVG) that runs hidden code",
                "This image file contains code that can open websites or build other files "
                "when you open it. Fake SVG attachments are a popular way to steal passwords.",
                SRC)
    elif has_script:
        ctx.add(Level.WARNING, "A drawing (SVG) that contains code",
                "SVG images can contain code. Normal pictures do not need it.", SRC)
    if "<foreignobject" in low and ("<form" in low or "<iframe" in low or "<input" in low):
        ctx.add(Level.WARNING, "A drawing (SVG) that contains a form or web page",
                "This image hides a web form inside it, which can be used to steal passwords.", SRC)
    check_html(ctx, text, where=" (inside the drawing)")


# --------------------------------------------------------------------------- email

def check_email(ctx) -> None:
    msg = email.message_from_bytes(ctx.data, policy=policy.default)
    from_hdr = str(msg.get("From", ""))
    reply_hdr = str(msg.get("Reply-To", ""))
    m = re.search(r"@([\w.\-]+)", from_hdr)
    from_domain = m.group(1).lower() if m else ""
    display = from_hdr.split("<")[0].strip().strip('"')

    brand = brand_in_name(display.lower())
    if brand and from_domain and not any(_host_matches(from_domain, d) for d in BRANDS[brand]):
        ctx.add(Level.DANGER, f"The sender pretends to be {brand_name(brand)}",
                f"The sender's name says \"{display}\", but the email really comes from "
                f"\"{from_domain}\", which does not belong to {brand_name(brand)}.", SRC,
                f"From: {from_hdr}")
    else:
        if from_domain and impersonated_brand(from_domain):
            ctx.add(Level.DANGER, "The sender's address imitates a well-known company",
                    f"The email comes from \"{from_domain}\", a look-alike address.", SRC,
                    f"From: {from_hdr}")

    m2 = re.search(r"@([\w.\-]+)", reply_hdr)
    if m2 and from_domain and m2.group(1).lower() != from_domain:
        ctx.add(Level.NOTICE, "Replies would go to a different address",
                f"The email comes from \"{from_domain}\" but your reply would go to "
                f"\"{m2.group(1).lower()}\". Scammers do this to receive your answers.", SRC,
                f"Reply-To: {reply_hdr}")

    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or []).lower()
    if re.search(r"(spf|dkim|dmarc)=(fail|softfail)", auth):
        ctx.add(Level.WARNING, "The sender could not be verified",
                "The email system could not confirm that this message really comes from "
                "the address it shows. The sender may be forged.", SRC, auth[:500])

    body_text, body_html = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            ctx.engine.scan_embedded(ctx, filename or "attachment", payload, "Email attachment")
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("latin-1", "replace")
        if ctype == "text/html":
            body_html.append(str(content))
        elif ctype.startswith("text/"):
            body_text.append(str(content))

    subject = str(msg.get("Subject", ""))
    link_score = 0
    for h in body_html:
        link_score += check_html(ctx, h, where=" in the email")
    plain = subject + "\n" + "\n".join(body_text)
    link_score += check_urls(ctx, URL_IN_TEXT.findall(plain), plain, SRC, "in the email")
    if not body_html:
        check_scam_text(ctx, plain, link_score)
    else:
        check_scam_text(ctx, subject, link_score)


# --------------------------------------------------------------------------- entry

def scan(ctx) -> None:
    fam = ctx.family
    if fam == "email":
        check_email(ctx)
        return
    text = ctx.text()
    if fam == "svg":
        check_svg(ctx, text)
    elif fam in ("html",) or (fam == "xml" and "<html" in text[:5000].lower()):
        check_html(ctx, text)
    else:
        text = text[:TEXT_LIMIT]
        urls = URL_IN_TEXT.findall(text)
        link_score = check_urls(ctx, urls, text)
        check_scam_text(ctx, text, link_score)
