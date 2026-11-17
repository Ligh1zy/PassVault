"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

import math
from zxcvbn import zxcvbn as zxcvbn_analyze


class StrengthScorer:
    
    """
    This class directly implements the zxcvbn algorithm created by Dropbox. 
    This algorithm focuses on a direct analysis of common phrases within the input password.
    With this algorithm's analysis in joined by the mathematical entropy score, the user
    can have a clearer idea of the password's security.
    """
    
    #A failsafe of hardcoded common passwords in case audit is unsuccessful
    COMMON_PASSWORDS = {
        "password", "password1", "123456", "123456789", "qwerty",
        "admin", "letmein", "welcome", "iloveyou", "abc123", "admin123"
    }

    def analyze(self, password, user_inputs=None):
        
        if not isinstance(password, str):
            raise TypeError("Password must be string (phrase).")
        
        if user_inputs is None:
            user_inputs = []
        
        #This TypeError acts as a safe gaurd in case in the back-end the input accidentally
        #implements incorrectly
        if not isinstance(user_inputs, list):
            raise TypeError("user_inputs must be a list")
        
        if not all(isinstance(value, str) for value in user_inputs):
            raise TypeError("Every user_inputs element must be a string.")
        
        try:
            from zxcvbn import zxcvbn as zxcvbn_analyze
        except ImportError as error:
            raise ImportError(
                "The zxcvbn is required. Please install it using:"
                "python -m pip install zxcvbn"
            ) from error
            
        #Perform the zxcvbn analysis
        result = zxcvbn_analyze(
            password,
            user_inputs=list(user_inputs)
        )
        
        #Extract the zxcvbn's original score (0-4)
        zxcvbn_score = result["score"]
        
        if not isinstance(zxcvbn_score, int) or zxcvbn_score not in range(5):
            raise ValueError("invalid zxcvbn score")
        
        #Transforms the original score into PassVault's 0-100 scale
        score = zxcvbn_score * 25
        
        labels = {
            0: "Very Weak",
            1: "Weak",
            2: "Fair",
            3: "Strong",
            4: "Very Strong"
        }
        label = labels[zxcvbn_score]
        
        feedback = result["feedback"]
        
        weaknesses = []
        
        if feedback["warning"]:
            weaknesses.append(feedback["warning"])
        
        weaknesses.extend(feedback("suggestions", []))
        
        
        if password.casefold() in self.COMMON_PASSWORDS:
            common_warning = "This password appears in PassVault's common-password list."
            if common_warning not in weaknesses:
                weaknesses.append(common_warning)
            score = 0
            label = "Very Weak"
        
        guess_entropy_bits = (
            #Guess entropy using the following mathematical equation:
            #H = L * log2(N)
            #H = estimated entropy in bits
            #L = password length
            #N = size of the character pool
            result["guesses_log10"] * math.log2(10)
        )
        
        #Return the values using PassVault's structure
        return {
            "score" : score,
            "label" : label,
            "entropy" : guess_entropy_bits,
            "weaknesses" : weaknesses,
            "zxcvbn_score" : zxcvbn_score,
            "guesses" : result["guesses"],
            "guess_entropy_bits" : guess_entropy_bits,
            "crack_times" : result["crack_times_display"]
        }
            
