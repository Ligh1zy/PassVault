"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

import hashlib
import hmac
import secrets


class ReuseDetector:
    #Detect identical passwords using ephemeral salted HMAC-SHA256 values.

    def detect_reuse(self, entries):
        salt = secrets.token_bytes(16)  # one shared random salt for this audit
        groups = {}
        results = {}
        
        #Create the fingerprints for each password and group matching entries
        for entry in entries:
            fingerprint = hmac.new(
                salt,
                entry.password.encode("utf-8"),
                hashlib.sha256
            ).digest()

            #Create a new group if this fingerprint does not exist.
            if fingerprint not in groups:
                groups[fingerprint] = []
                
            #Add to existing group 
            groups[fingerprint].append(entry.id)
            
        #Analyze each group
        group_number = 1
        
        for entry_ids in groups.values():
            
            reuse_count = len(entry_ids)
            reused = reuse_count > 1
            
            if reused:
                group_id = f"Group - {group_number}"
                group_number += 1
                
            else: 
                group_id = None
        
            #Generate the result for every entry
            for entry_id in entry_ids:
                
                results[entry_id] = {
                    "is_reused" : reused,
                    "group_id" : group_id,
                    "reuse_count" : (
                        reuse_count 
                        if reused
                        else 0
                    )
                }
            
        #Return the analysis without exposing fingerprints or salts
        return results
    
    
        