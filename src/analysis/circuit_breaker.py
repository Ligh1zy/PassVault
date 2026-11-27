"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

from enum import Enum
import time


class CircuitState(Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    #Stops repeated network calls after failures and permits one recovery probe.

    def __init__(self, failure_threshold=3, recovery_timeout=30, clock=None):
        if not isinstance(failure_threshold, int) or failure_threshold < 1:
            raise ValueError("failure_threshold must be a positive integer.")
        if recovery_timeout < 0:
            raise ValueError("recovery_timeout cannot be negative.")
        
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._clock = clock or time.monotonic
        self.failure_count = 0
        self.state = CircuitState.CLOSED
        self.opened_at = None
        self._probe_in_progress = False

    def allow_request(self):
        if self.state == CircuitState.CLOSED:
            return True
        
        if self.state == CircuitState.OPEN:
            if self._clock() - self.opened_at >= self.recovery_timeout:
                self.state = CircuitState.HALF_OPEN
                self._probe_in_progress = True
                return True
            return False
        
        if self.state == CircuitState.HALF_OPEN and not self._probe_in_progress:
            self._probe_in_progress = True
            return True
        return False

    def record_success(self):
        self.failure_count = 0
        self.state = CircuitState.CLOSED
        self.opened_at = None
        self._probe_in_progress = False

    def record_failure(self):
        self.failure_count += 1
        self._probe_in_progress = False
        if (self.state == CircuitState.HALF_OPEN 
            or self.failure_count >= self.failure_threshold
        ):
            self.state = CircuitState.OPEN
            self.opened_at = self._clock()
            
            SecurityReport
