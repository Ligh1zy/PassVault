"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

class BreachCache:
    """
    In-memory cache of valid HIBP range responses.
    Keys are five-character SHA-1 prefixes; values are response text.
    The cache is not authoritative storage and is cleared when the process exits.
    """

    def __init__(self):
        self._responses = {}

    def get(self, prefix):
        return self._responses.get(prefix)

    def put(self, prefix, response_text):
        self._responses[prefix] = response_text

    def clear(self):
        self._responses.clear()

