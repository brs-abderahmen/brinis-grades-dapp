"""Block, proof of work and full validation of a chain of grade publications.
Author: Abderahmen Brinis (Block / is_chain_valid come from my Labs 2-5, extended for the exam)

A transaction = one grade publication, signed by its author:
    {"type": "GRADE", "record_id": sha256("student|course"), "author": "teacher",
     "meta":  envelope({"student", "student_name", "course"})   readers: teacher, student, registrar, dean
     "value": envelope({"grade", "out_of"})                     readers: teacher, student, registrar
     "published_at": ..., "signature": RSA-PSS of the author over every other field}
"""
import hashlib
import json
import time

from config import ACTORS, DIFFICULTY, WRITER_ROLE
from crypto_utils import load_public_key, verify


def record_id(student, course):
    """Public identifier of a (student, course) pair: lets every node enforce 'one grade per course' without
    reading the grade. It is a hash, so it does not reveal the value."""
    return hashlib.sha256(f"{student}|{course}".encode()).hexdigest()


def tx_signed_part(tx):
    return {k: v for k, v in tx.items() if k != "signature"}


class Block:
    def __init__(self, index, previous_hash, transactions, timestamp=None, nonce=0, miner=None,
                 hash=None, miner_signature=None):
        self.index = index
        self.timestamp = time.time() if timestamp is None else timestamp
        self.previous_hash = previous_hash
        self.transactions = transactions
        self.nonce = nonce
        self.miner = miner
        self.hash = hash or self.calculate_hash()
        self.miner_signature = miner_signature

    def transactions_digest(self):
        """SHA-256 of the transactions (recomputed at every check, so any change in a transaction changes the block hash)."""
        data = json.dumps(self.transactions, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(data.encode()).hexdigest()

    def _hash_with(self, tx_digest, nonce):
        header = f"{self.index}|{self.timestamp}|{self.previous_hash}|{tx_digest}|{self.miner}|{nonce}"
        return hashlib.sha256(header.encode()).hexdigest()

    def calculate_hash(self):
        return self._hash_with(self.transactions_digest(), self.nonce)

    def proof_of_work(self, difficulty=DIFFICULTY):
        digest = self.transactions_digest()       # transactions do not change while mining
        self.hash = self._hash_with(digest, self.nonce)
        while not self.hash.startswith("0" * difficulty):
            self.nonce += 1
            self.hash = self._hash_with(digest, self.nonce)
        return self.hash

    def to_dict(self):
        return {"index": self.index, "timestamp": self.timestamp, "previous_hash": self.previous_hash,
                "transactions": self.transactions, "nonce": self.nonce, "miner": self.miner,
                "hash": self.hash, "miner_signature": self.miner_signature}

    @staticmethod
    def from_dict(d):
        # the stored hash is kept as is: validation recomputes it and compares
        return Block(d["index"], d["previous_hash"], d["transactions"], d["timestamp"], d["nonce"],
                     d.get("miner"), d["hash"], d.get("miner_signature"))


def genesis_block():
    return Block(0, "0", [], timestamp=0, nonce=0, miner=None)   # identical on every node


GENESIS_HASH = genesis_block().hash


# ------------------------------------------------------------------ validation rules
def check_transaction(tx, known_ids):
    """Returns None if the transaction is acceptable, otherwise the reason it is refused."""
    if not isinstance(tx, dict) or tx.get("type") != "GRADE":
        return "malformed transaction"
    author = tx.get("author")
    if author not in ACTORS:
        return f"unknown author '{author}'"
    if ACTORS[author]["role"] != WRITER_ROLE:
        return f"author '{author}' is a {ACTORS[author]['role']}: only the teacher can publish grades"
    if not verify(load_public_key(author), tx_signed_part(tx), tx.get("signature")):
        return f"signature does not match the public key of '{author}' (forged or modified transaction)"
    if tx.get("record_id") in known_ids:
        return "a grade already exists for this student and course (a published grade cannot be replaced)"
    return None


def check_block(block, previous, known_ids, difficulty=DIFFICULTY):
    """Checks one block against the previous one. Returns None or the reason it is invalid."""
    recomputed = block.calculate_hash()
    if block.hash != recomputed:
        return (f"stored hash {block.hash[:12]}... does not match the recomputed hash {recomputed[:12]}... "
                f"-> the content of the block was modified")
    if block.previous_hash != previous.hash:
        return f"previous_hash {block.previous_hash[:12]}... does not point to block #{previous.index} ({previous.hash[:12]}...)"
    if block.index != previous.index + 1:
        return "wrong block index"
    if not block.hash.startswith("0" * difficulty):
        return f"no valid proof of work (hash must start with {'0' * difficulty})"
    if block.miner not in ACTORS or not verify(load_public_key(block.miner), block.hash, block.miner_signature):
        return f"miner signature invalid for '{block.miner}'"
    ids = set(known_ids)
    for i, tx in enumerate(block.transactions):
        reason = check_transaction(tx, ids)
        if reason:
            return f"transaction {i}: {reason}"
        ids.add(tx["record_id"])
    return None


def validate_chain(chain, difficulty=DIFFICULTY):
    """Full integrity check. Returns [] when the chain is valid, else a list of (block index, problem)."""
    if not chain or chain[0].hash != GENESIS_HASH or chain[0].calculate_hash() != GENESIS_HASH:
        return [(0, "genesis block differs from the network genesis")]
    problems, ids = [], set()
    for prev, block in zip(chain, chain[1:]):
        reason = check_block(block, prev, ids, difficulty)
        if reason:
            problems.append((block.index, reason))
        ids.update(tx.get("record_id") for tx in block.transactions if isinstance(tx, dict))
    return problems
