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
            
        #Perform the zxcvbn analysis
        result = zxcvbn_analyze(
            password,
            user_inputs=list(user_inputs)
        )
        
        #Extract the zxcvbn's original score (0-4)
        zxcvbn_score = result["score"]
        
        #Transforms the original score into PassVault's 0-100 scale
        score = zxcvbn_score * 25
        
        match zxcvbn_score:
            case 0: 
                label = "Very Weak"
            case 1: 
                label = "Weak"
            case 2: 
                label = "Fair"
            case 3: 
                label = "Strong"
            case 4: 
                label = "Very Strong"
            case _:
                raise ValueError("Invalid zxcvbn score.")
        
        feedback = result["feedback"]
        
        weaknesses = []
        
        if feedback["warning"]:
            weaknesses.append(feedback["warning"])
        
        weaknesses.extend(feedback["suggestions"])
        
        
        
        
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
            
