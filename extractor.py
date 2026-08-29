import re
import ipaddress
import socket
import ssl
from urllib.parse import urlparse

class URLExtractor:
    def __init__(self, url):
        self.url = url
        # Ensure it has a scheme for parsing
        if not url.startswith("http://") and not url.startswith("https://"):
            self.parsed_url = urlparse("http://" + url)
        else:
            self.parsed_url = urlparse(url)
        self.domain = self.parsed_url.netloc
        self.path = self.parsed_url.path

    def get_features(self, include_network=True):
        """Extracts continuous structural features and boolean NLP flags"""
        features = {
            'url_length': len(self.url),
            'domain_length': len(self.domain),
            'path_length': len(self.path),
            'subdomain_count': self._subdomain_count(),
            'special_char_count': len(re.findall(r'[-@_?&]', self.url)),
            'digit_count': len(re.findall(r'\d', self.url)),
            'has_https': 1 if self.url.startswith("https://") else 0,
            
            # NLP Keywords (Boolean 1 or 0)
            'has_login': 1 if 'login' in self.url.lower() else 0,
            'has_verify': 1 if 'verify' in self.url.lower() else 0,
            'has_secure': 1 if 'secure' in self.url.lower() else 0,
            'has_account': 1 if 'account' in self.url.lower() else 0,
            'has_banking': 1 if 'banking' in self.url.lower() else 0,
            'has_admin': 1 if 'admin' in self.url.lower() else 0,
            
            # IP bypass
            'has_ip': self._having_ip()
        }
        
        if include_network:
            features['DNSRecord'] = self._dns_record()
            features['SSLfinal_State'] = self._ssl_final_state()
            
        return features
        
    def get_flags(self):
        """Extracts human-readable diagnostic flags for the UI based on continuous features"""
        flags = []
        
        # We can extract features without network first to avoid double delay, 
        # or just extract all if we are caching. For UI flags, let's extract all.
        f = self.get_features(include_network=True)
        
        if f['has_ip'] == 1:
            flags.append("Suspicious IP address detected in domain")
        if f['url_length'] > 75:
            flags.append(f"Abnormally long URL ({f['url_length']} chars)")
        if f['subdomain_count'] >= 3:
            flags.append("Multiple subdomains detected")
        if f['special_char_count'] > 5:
            flags.append(f"High number of special characters ({f['special_char_count']})")
        
        # Aggregate keywords
        keywords = []
        for kw in ['login', 'verify', 'secure', 'account', 'banking', 'admin']:
            if f[f'has_{kw}'] == 1:
                keywords.append(kw)
        if keywords:
            flags.append(f"Sensitive keyword(s) found in URL: {', '.join(keywords)}")
            
        if f.get('DNSRecord') == 0:
            flags.append("Domain does not resolve to a valid IP (DNS failure)")
        if f.get('SSLfinal_State') == 0:
            flags.append("Invalid, missing, or untrusted SSL certificate")
            
        return flags

    def _subdomain_count(self):
        domain_str = re.sub(r'^www\.', '', self.domain.split(':')[0])
        return len(domain_str.split('.'))

    def _having_ip(self):
        try:
            domain_no_port = self.domain.split(':')[0]
            ipaddress.ip_address(domain_no_port)
            return 1
        except ValueError:
            return 0

    def _dns_record(self):
        """Check if domain resolves. 1 if valid, 0 if failure."""
        try:
            domain_no_port = self.domain.split(':')[0]
            if not domain_no_port:
                return 0
            socket.gethostbyname(domain_no_port)
            return 1
        except Exception:
            return 0

    def _ssl_final_state(self):
        """Check if SSL is valid. 1 if valid cert, 0 otherwise."""
        if self.parsed_url.scheme != 'https':
            return 0
        try:
            import certifi
            domain_no_port = self.domain.split(':')[0]
            if not domain_no_port:
                return 0
            ctx = ssl.create_default_context(cafile=certifi.where())
            with socket.create_connection((domain_no_port, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain_no_port):
                    pass
            return 1
        except Exception as e:
            return 0
