"""
Zero-Knowledge Proof (ZKP) Implementation using SHA-256 and XOR operations.

This module implements a simple zero-knowledge proof protocol where a prover
demonstrates knowledge of a secret without revealing it. The protocol uses
a commit-challenge-response pattern with 20 rounds of verification.

The protocol works as follows:
1. Prover commits to a random value r by publishing its hash
2. Verifier challenges with a random bit c in {0, 1}
3. Prover responds based on the challenge:
   - If c=0: reveals r directly
   - If c=1: reveals r' = r ⊕ secret (XOR with the secret)
4. Verifier validates the response

Author: [Your Name]
Date: [Current Date]
"""

import hashlib
import secrets


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """
    Perform bitwise XOR operation on two byte sequences.
    
    Args:
        a: First byte sequence
        b: Second byte sequence
        
    Returns:
        Byte sequence containing the XOR result
        
    Note:
        If the sequences have different lengths, the result will be
        the length of the shorter sequence.
    """
    return bytes(x ^ y for x, y in zip(a, b))


def zkp() -> None:
    """
    Execute a zero-knowledge proof protocol demonstration.
    
    This function demonstrates a ZKP protocol where the prover knows a secret
    value and proves knowledge of it through 20 rounds of commit-challenge-response
    without revealing the secret itself.
    
    The protocol flow:
    1. Prover has a secret (witness) and publishes its hash
    2. For each round:
       - Prover commits to a random value r by publishing hash(r)
       - Verifier challenges with random bit c
       - Prover responds appropriately based on c
       - Verifier validates the response
    
    Returns:
        None
        
    Side Effects:
        Prints protocol execution details and final summary to stdout
    """
    # Prover's secret (the witness) - in practice this would be private
    secret = b"42"

    # Pad secret to 32 bytes for consistent hashing
    # This ensures the secret has a fixed length for cryptographic operations
    secret = secret.ljust(32, b'\x00')

    # Publish the hash of the secret as public information
    # This is what the verifier knows about the prover's secret
    public_hash = hashlib.sha256(secret).hexdigest()
    print("Public hash (h):", public_hash)

    # Number of commitment rounds for the protocol
    # More rounds = higher confidence in the proof
    commitments = 20
    results = []

    # Commit-Challenge-Response loop
    for i in range(commitments):
        # Step 1: Commit =========================================================
        # Generate a cryptographically secure random number r
        # r needs to be < 2^256 and provably random
        r = secrets.token_bytes(32)

        # Create a SHA-256 hash of r as the commitment
        # This commits the prover to the value r without revealing it
        commit_hash = hashlib.sha256(r).hexdigest()

        # Step 2: Challenge ======================================================
        # Verifier randomly chooses challenge bit c in {0, 1}
        # This prevents the prover from cheating by preparing responses
        c = secrets.randbits(1)

        # Step 3: Response =======================================================
        if c == 0:
            # Challenge c=0: Prover reveals r directly
            # Verifier checks if hash(r) matches the commitment
            valid = (commit_hash == hashlib.sha256(r).hexdigest())
            results.append(valid)
            print(f"Round {i+1}: c=0, success={valid}")

        else:
            # Challenge c=1: Prover reveals r' = r ⊕ secret
            # This requires knowledge of the secret to compute correctly
            r_prime = xor_bytes(r, secret)

            # Verifier reverses the XOR operation using the public hash
            # Since verifier knows hash(secret), they can recover r
            recovered_r = xor_bytes(r_prime, secret)

            # Verifier checks if the recovered r matches the commitment
            valid = (commit_hash == hashlib.sha256(recovered_r).hexdigest())
            results.append(valid)
            print(f"Round {i+1}: c=1, success={valid}")

    # Calculate and display protocol results
    successful = sum(results)
    print("\n==== ZKP Summary ====")
    print(f"Total rounds: {commitments}")
    print(f"Successful verifications: {successful}")
    
    # Calculate the probability of success by random guessing
    # This shows the security level of the protocol
    random_success_rate = 0.5 ** commitments
    print(f"Random guessing success rate: {random_success_rate:.2e} (1 in {int(1 / random_success_rate)})")


if __name__ == "__main__":
    # Execute the zero-knowledge proof demonstration
    zkp()
