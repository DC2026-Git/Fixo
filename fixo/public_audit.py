"""Bounded, read-only public HTML inspection. No credentials, cookies or JS execution."""
import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urlsplit, urlunsplit
from bs4 import BeautifulSoup

MAX_HTML = 1024 * 1024

class AuditError(ValueError):
    pass

def validate_url(url):
    try:
        u = urlsplit(url.strip())
        if u.scheme not in ('http', 'https') or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise ValueError()
        if u.port not in (None, 443 if u.scheme == 'https' else 80):
            raise ValueError()
        host = u.hostname.encode('idna').decode('ascii')
        if any(c in url for c in '\r\n\t\\') or '%' in host or len(url) > 2000:
            raise ValueError()
        return u, host
    except (ValueError, UnicodeError):
        raise AuditError('Enter a public HTTP(S) page URL, without credentials, query parameters or fragments.')

def public_ip(host, port):
    try:
        ips = [ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except OSError as exc:
        raise AuditError('Website DNS lookup failed.') from exc
    if not ips or any(not i.is_global or i.is_multicast or i.is_reserved or getattr(i, 'ipv4_mapped', None) is not None for i in ips):
        raise AuditError('Private, reserved or non-public addresses are not allowed.')
    return str(ips[0])

def fetch_html(url):
    u, host = validate_url(url)
    port = 443 if u.scheme == 'https' else 80
    ip = public_ip(host, port)
    # Pin the validated address; preserve original hostname for TLS certificate checks.
    cls = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
    conn = cls(host, port, timeout=8)
    conn._create_connection = lambda address, timeout=None, source_address=None: socket.create_connection((ip, port), timeout, source_address)
    deadline = time.monotonic() + 18
    try:
        conn.request('GET', u.path or '/', headers={'User-Agent':'FixoReadOnly/2.0', 'Accept':'text/html,application/xhtml+xml', 'Accept-Encoding':'identity'})
        r = conn.getresponse()
        if 300 <= r.status < 400:
            raise AuditError('Redirect detected. Enter the final public page URL directly.')
        if r.status != 200:
            raise AuditError(f'Website returned HTTP {r.status}.')
        if r.getheader('Content-Type','').split(';')[0].strip().lower() not in ('text/html','application/xhtml+xml'):
            raise AuditError('URL did not return HTML.')
        if r.getheader('Content-Encoding','identity').lower() != 'identity':
            raise AuditError('Compressed response not supported in this bounded scanner.')
        chunks=[]; total=0
        while True:
            if time.monotonic() > deadline:
                raise AuditError('Website download exceeded the time budget.')
            chunk=r.read1(16384)
            if not chunk: break
            total += len(chunk)
            if total > MAX_HTML: raise AuditError('Page exceeds the 1 MB scan limit.')
            chunks.append(chunk)
        return b''.join(chunks)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise AuditError('Could not retrieve the public page securely.') from exc
    finally:
        conn.close()

RULES = {
 'title_missing': ('Missing title', 'Add a unique, descriptive title.'),
 'title_duplicate': ('Multiple title tags', 'Keep one descriptive title.'),
 'description_missing': ('Missing meta description', 'Add a relevant page description.'),
 'description_duplicate': ('Multiple meta descriptions', 'Keep one meta description.'),
 'canonical_missing': ('No canonical tag found', 'Review canonical requirements before adding one.'),
 'h1_missing': ('No H1 found', 'Add a descriptive main heading if appropriate.'),
 'h1_multiple': ('Multiple H1 headings', 'Review heading hierarchy; multiple H1s are not automatically an SEO error.'),
 'alt_missing': ('Images without alt attributes', 'Add meaningful alt text or empty alt for decorative images.'),
 'lang_missing': ('Missing document language', 'Specify the correct language on the HTML element.'),
 'viewport_missing': ('Missing viewport metadata', 'Review mobile viewport configuration.'),
}

def inspect_html(data):
    soup=BeautifulSoup(data,'html.parser')
    titles=soup.find_all('title'); desc=soup.find_all('meta',attrs={'name':lambda v: v and v.lower()=='description'})
    h1=soup.find_all('h1'); imgs=soup.find_all('img'); missing=sum(not i.has_attr('alt') for i in imgs)
    checks={'title_missing':not any(t.get_text(strip=True) for t in titles), 'title_duplicate':len(titles)>1,
      'description_missing':not any(str(t.get('content','')).strip() for t in desc), 'description_duplicate':len(desc)>1,
      'canonical_missing':not soup.find('link',rel='canonical'), 'h1_missing':not h1,'h1_multiple':len(h1)>1,
      'alt_missing':missing>0,'lang_missing':not soup.html or not soup.html.get('lang'),
      'viewport_missing':not soup.find('meta',attrs={'name':lambda v:v and v.lower()=='viewport'})}
    return {'title':titles[0].get_text(strip=True)[:200] if titles else '', 'description':str(desc[0].get('content',''))[:400] if desc else '',
      'counts':{'h1':len(h1),'images':len(imgs),'missing_alt':missing}, 'findings':[{'id':k,'title':RULES[k][0],'recommendation':RULES[k][1]} for k,v in checks.items() if v]}
