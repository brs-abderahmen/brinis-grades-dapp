"""One node of the grades DApp. Each node hosts ONE actor, keeps ITS OWN copy of the blockchain (data/<actor>_chain.json)
and serves a web interface showing only what this actor is allowed to see.
Author: Abderahmen Brinis - Blockchain practical exam, 12/12/2026

Run:  python node.py --actor teacher        (ports and actors are in config.py)

REST API between nodes:
    GET  /api/status   name, role, chain length, last hash, validity
    GET  /api/chain    the full chain (JSON)
    POST /api/block    a peer announces a newly mined block -> full validation, append or refuse
Web interface (same port):
    GET  /             view of the actor
    POST /publish      (teacher) sign, encrypt, mine (PoW 4) and broadcast a grade
    POST /verify       reload this node's chain from disk and run the full integrity check
    POST /repair       replace a corrupted chain by the longest valid chain of the peers
    POST /attack/...   security tests (forged grade, tampered storage)
"""
import argparse
import json
import logging
import os
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
from flask import Flask, jsonify, redirect, render_template_string, request, url_for

import crypto_utils as cu
from blockchain import Block, check_block, genesis_block, record_id, validate_chain
from config import ACTORS, CLOUD, COURSES, DIFFICULTY, label_of, meta_readers, url_of, value_readers

BASE = Path(__file__).resolve().parent
SYNC_PERIOD = 4          # seconds between two background synchronisations
TIMEOUT = (5, 20) if CLOUD else (0.4, 3)   # (connect, read): an offline node must not block the others


class Node:
    def __init__(self, actor):
        self.actor = actor
        self.name = ACTORS[actor]["name"]
        self.role = ACTORS[actor]["role"]
        self.port = ACTORS[actor]["port"]
        self.peers = [a for a in ACTORS if a != actor]
        if not CLOUD:
            cu.generate_keypair(actor)              # no-op if setup_keys.py already created it
        self.private_key = cu.load_private_key(actor)   # only THIS node reads its private key
        self.file = BASE / "data" / f"{actor}_chain.json"
        self.file.parent.mkdir(exist_ok=True)
        self.lock = threading.RLock()
        self.chain = [genesis_block()]
        self.logs = deque(maxlen=80)
        self.peer_status = {p: {"online": False, "length": None} for p in self.peers}
        self.notice = None                          # result of the last action, shown on the page

    # ------------------------------------------------------------------ helpers
    def log(self, msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self.logs.appendleft(line)
        print(f"{self.actor:>10} | {line}", flush=True)

    def set_notice(self, kind, title, lines=()):
        self.notice = {"kind": kind, "title": title, "lines": list(lines), "time": time.strftime("%H:%M:%S")}

    def known_ids(self, chain=None):
        return {tx["record_id"] for b in (chain or self.chain)[1:] for tx in b.transactions if isinstance(tx, dict)}

    def save(self):
        self.file.write_text(json.dumps([b.to_dict() for b in self.chain], indent=1, ensure_ascii=False), encoding="utf-8")

    def read_disk(self):
        if not self.file.exists():
            return None
        return [Block.from_dict(d) for d in json.loads(self.file.read_text(encoding="utf-8"))]

    # ------------------------------------------------------------------ startup / synchronisation
    def start(self):
        disk = self.read_disk()
        if disk:
            problems = validate_chain(disk)
            if problems:
                self.log(f"chain found on disk is CORRUPTED ({problems[0][1]}): ignored")
            else:
                self.chain = disk
                self.log(f"restarted: {len(disk)} blocks loaded from disk (last hash {disk[-1].hash[:12]}...)")
        else:
            self.log("first start: genesis block only")
        self.save()
        self.refresh_peers()
        self.sync(repair=True, reason="startup")
        threading.Thread(target=self.background, daemon=True).start()

    def background(self):
        while True:
            time.sleep(SYNC_PERIOD)
            try:
                self.refresh_peers()
                self.sync(repair=False, reason="periodic")
            except Exception as e:  # never kill the node because of a peer
                self.log(f"sync error: {e}")

    def _get(self, peer, route):
        try:
            return requests.get(url_of(peer) + route, timeout=TIMEOUT).json()
        except (requests.RequestException, ValueError):
            return None

    def refresh_peers(self):
        with ThreadPoolExecutor(len(self.peers)) as ex:
            results = dict(zip(self.peers, ex.map(lambda p: self._get(p, "/api/status"), self.peers)))
        for p, st in results.items():
            was = self.peer_status[p]["online"]
            self.peer_status[p] = {"online": st is not None, "length": st and st["length"]}
            if was and st is None:
                self.log(f"peer {p} (:{ACTORS[p]['port']}) is OFFLINE - continuing with the other nodes")
            elif not was and st is not None:
                self.log(f"peer {p} (:{ACTORS[p]['port']}) is online")

    def sync(self, repair=False, reason=""):
        """Consensus: adopt the LONGEST VALID chain of the network. With repair=True a corrupted local chain is
        also replaced by a valid chain of the same length."""
        own_valid = not validate_chain(self.chain)
        threshold = 0 if (repair and not own_valid) else len(self.chain)
        with ThreadPoolExecutor(len(self.peers)) as ex:
            answers = dict(zip(self.peers, ex.map(lambda p: self._get(p, "/api/chain"), self.peers)))
        best, best_from, refused = None, None, []
        for peer, ans in answers.items():
            if not ans:
                continue
            chain = [Block.from_dict(d) for d in ans["chain"]]
            if len(chain) <= max(threshold, len(best) if best else 0):
                continue
            problems = validate_chain(chain)
            if problems:
                refused.append(f"{peer}: block #{problems[0][0]} {problems[0][1]}")
                continue
            best, best_from = chain, peer
        for r in refused:
            self.log(f"chain of {r} -> refused")
        if best:
            with self.lock:
                old = len(self.chain)
                self.chain = best
                self.save()
            self.log(f"{reason} sync: adopted the longest valid chain from {best_from} ({old} -> {len(best)} blocks)")
            return True, best_from, old
        return False, None, len(self.chain)

    # ------------------------------------------------------------------ blocks
    def broadcast(self, block):
        def send(peer):
            try:
                r = requests.post(url_of(peer) + "/api/block", json={"block": block.to_dict(), "from": self.actor}, timeout=TIMEOUT)
                body = r.json()
                return "accepted" if r.ok else f"REFUSED: {body.get('reason')}"
            except requests.RequestException:
                return "unreachable (node offline)"
        with ThreadPoolExecutor(len(self.peers)) as ex:
            return dict(zip(self.peers, ex.map(send, self.peers)))

    def receive_block(self, block, sender):
        with self.lock:
            last = self.chain[-1]
            if any(b.hash == block.hash for b in self.chain):
                return 200, {"accepted": True, "reason": "already known"}
            if block.index == last.index + 1:
                reason = check_block(block, last, self.known_ids())
                if reason:
                    self.log(f"block #{block.index} from {sender} REFUSED: {reason}")
                    return 400, {"accepted": False, "reason": reason}
                self.chain.append(block)
                self.save()
                self.log(f"block #{block.index} from {sender} verified (PoW, hashes, signatures) and added")
                return 200, {"accepted": True}
            if block.index > last.index + 1:
                self.log(f"block #{block.index} from {sender} is ahead of my chain -> running consensus")
                threading.Thread(target=self.sync, kwargs={"reason": "catch-up"}, daemon=True).start()
                return 202, {"accepted": False, "reason": "behind, syncing"}
            reason = f"block #{block.index} conflicts with my chain (fork): longest chain rule applies"
            self.log(reason)
            return 409, {"accepted": False, "reason": reason}

    def mine_and_broadcast(self, tx):
        with self.lock:
            last = self.chain[-1]
            block = Block(last.index + 1, last.hash, [tx], miner=self.actor)
            t0 = time.time()
            block.proof_of_work(DIFFICULTY)
            block.miner_signature = cu.sign(self.private_key, block.hash)
            reason = check_block(block, last, self.known_ids())
            if reason:
                return None, reason, {}
            self.chain.append(block)
            self.save()
        dt = time.time() - t0
        self.log(f"MINED block #{block.index} in {dt:.2f}s (nonce {block.nonce}, hash {block.hash[:16]}...)")
        results = self.broadcast(block)
        for p, r in results.items():
            self.log(f"  -> {p}: {r}")
        return block, dt, results

    # ------------------------------------------------------------------ what this actor can read
    def try_open(self, envelope):
        try:
            return cu.open_envelope(envelope, self.actor, self.private_key)
        except Exception:
            return None

    def records(self):
        rows = []
        for b in self.chain[1:]:
            for tx in b.transactions:
                if not isinstance(tx, dict) or "meta" not in tx:
                    continue
                rows.append({"block": b.index, "hash": b.hash, "author": tx.get("author"), "rid": tx.get("record_id", ""),
                             "time": time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(tx.get("published_at", 0))),
                             "meta": self.try_open(tx["meta"]), "value": self.try_open(tx["value"]),
                             "meta_ct": tx["meta"]["ciphertext"], "value_ct": tx["value"]["ciphertext"],
                             "meta_keys": sorted(tx["meta"]["keys"]), "value_keys": sorted(tx["value"]["keys"])})
        return rows


# ====================================================================== web application
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{{ node.name }} - Grades node :{{ node.port }}</title>
<style>
:root{--accent:{{ accent }};--ink:#1f2933;--muted:#616e7c;--line:#d9dee5;--bg:#f4f5f7}
*{box-sizing:border-box} body{margin:0;font-family:"Segoe UI",Roboto,Arial,sans-serif;font-size:14px;color:var(--ink);background:var(--bg)}
header{background:#fff;border-bottom:3px solid var(--accent);padding:12px 22px}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
h1{font-size:20px;margin:0} .sub{color:var(--muted);margin-top:2px}
.role{display:inline-block;background:var(--accent);color:#fff;border-radius:3px;padding:1px 8px;font-size:12px;text-transform:uppercase;letter-spacing:.5px;margin-left:6px;vertical-align:middle}
.stats{text-align:right;font-size:13px;color:var(--muted)} .stats b{color:var(--ink)}
.ok{color:#1e7b45;font-weight:600} .bad{color:#b42318;font-weight:600}
.net{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.peer{border:1px solid var(--line);border-radius:3px;padding:3px 8px;font-size:12px;background:#fafbfc}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;vertical-align:middle}
.on{background:#2f9e5b}.off{background:#c9372c}.me{background:var(--accent)}
main{padding:16px 22px;display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:16px}
@media (max-width:1100px){main{grid-template-columns:1fr}}
section{background:#fff;border:1px solid var(--line);border-radius:4px;padding:12px 14px;margin-bottom:16px}
h2{font-size:15px;margin:0 0 8px} p.hint{color:var(--muted);margin:0 0 8px;font-size:12.5px}
table{border-collapse:collapse;width:100%;font-size:13px} th,td{border-bottom:1px solid #e6e9ee;padding:6px 6px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px}
.grade{font-weight:700;font-size:15px} .mono{font-family:Consolas,monospace;font-size:11.5px;word-break:break-all;color:#52606d}
.locked{color:#8a6d00;background:#fff8e1;border:1px solid #f1dea0;border-radius:3px;padding:1px 6px;font-size:12px}
.notice{border-radius:4px;padding:10px 14px;margin:14px 22px 0;border:1px solid}
.notice.ok{background:#eef8f1;border-color:#a8d8b9;color:#14532d;font-weight:400} .notice.err{background:#fdf0ef;border-color:#f0b4ae;color:#7a1d14;font-weight:400}
.notice ul{margin:6px 0 0 18px;padding:0}
form.inline{display:inline} label{font-size:12.5px;color:var(--muted);display:block;margin-bottom:2px}
select,input{font:inherit;padding:5px 7px;border:1px solid #c4cbd4;border-radius:3px;background:#fff}
button{font:inherit;padding:6px 12px;border-radius:3px;border:1px solid var(--accent);background:var(--accent);color:#fff;cursor:pointer}
button.sec{background:#fff;color:var(--ink);border-color:#c4cbd4} button.warn{background:#fff;color:#b42318;border-color:#e3a39d}
.row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.blk{border:1px solid #e3e7ec;border-radius:3px;padding:7px 9px;margin-bottom:8px;font-size:12.5px}
.blk.badblk{border-color:#e3a39d;background:#fff6f5}
.log{font-family:Consolas,monospace;font-size:11.5px;max-height:260px;overflow:auto;white-space:pre-wrap;color:#323f4b}
</style></head><body>
<header><div class="top">
 <div><h1>{{ node.name }}<span class="role">{{ node.role }}</span></h1>
  <div class="sub">Grades DApp &middot; node <b>{{ label(node.actor) }}</b> &middot; actor id <code>{{ node.actor }}</code></div></div>
 <div class="stats">Blocks in my chain: <b>{{ node.chain|length }}</b> &nbsp;|&nbsp; PoW difficulty: <b>{{ difficulty }}</b><br>
  Last hash: <span class="mono">{{ node.chain[-1].hash[:24] }}...</span><br>
  {% if problems %}<span class="bad">Chain INVALID - block #{{ problems[0][0] }} altered</span>{% else %}<span class="ok">Chain verified: valid</span>{% endif %}</div>
</div>
<div class="net"><span class="peer"><span class="dot me"></span>{{ node.actor }}{% if not cloud %} :{{ node.port }}{% endif %} (this node)</span>
{% for p, st in node.peer_status.items() %}<span class="peer"><span class="dot {{ 'on' if st.online else 'off' }}"></span>{{ p }}{% if not cloud %} :{{ actors[p].port }}{% endif %} &mdash; {% if st.online %}online, {{ st.length }} blocks{% else %}<b>offline</b>{% endif %}</span>{% endfor %}
</div></header>
{% if node.notice %}<div class="notice {{ node.notice.kind }}"><b>{{ node.notice.title }}</b> <span style="color:#6b7785">({{ node.notice.time }})</span>
{% if node.notice.lines %}<ul>{% for l in node.notice.lines %}<li>{{ l }}</li>{% endfor %}</ul>{% endif %}</div>{% endif %}
<main><div>

{% if node.role == 'teacher' %}
<section><h2>Publish a grade</h2>
<p class="hint">The grade is encrypted for the student, the registrar and me; the (student, course) pair also for the dean. The transaction is signed with my private key, mined (proof of work) and sent to every node.</p>
<form method="post" action="{{ url_for('publish') }}" class="row">
 <div><label>Student</label><select name="student">{% for a, v in actors.items() if v.role == 'student' %}<option value="{{ a }}">{{ v.name }}</option>{% endfor %}</select></div>
 <div><label>Course</label><select name="course">{% for c in courses %}<option>{{ c }}</option>{% endfor %}</select></div>
 <div><label>Grade /20</label><input name="grade" type="number" min="0" max="20" step="0.25" value="14" style="width:80px"></div>
 <div><button>Sign, mine &amp; publish</button></div></form></section>
<section><h2>Grades I published</h2>
<table><tr><th>Block</th><th>Student</th><th>Course</th><th>Grade</th><th>Published</th></tr>
{% for r in rows if r.author == node.actor %}<tr><td>#{{ r.block }}</td><td>{{ r.meta.student_name }}</td><td>{{ r.meta.course }}</td><td class="grade">{{ r.value.grade|fmt }}/{{ r.value.out_of }}</td><td>{{ r.time }}</td></tr>
{% else %}<tr><td colspan="5" class="hint">No grade published yet.</td></tr>{% endfor %}</table></section>
{% endif %}

{% if node.role == 'student' %}
<section><h2>My grades</h2>
<table><tr><th>Block</th><th>Course</th><th>Grade</th><th>Published by</th><th>Published</th></tr>
{% for r in rows if r.meta and r.meta.student == node.actor %}<tr><td>#{{ r.block }}</td><td>{{ r.meta.course }}</td><td class="grade">{% if r.value %}{{ r.value.grade|fmt }}/{{ r.value.out_of }}{% else %}<span class="locked">cannot decrypt</span>{% endif %}</td><td>{{ actors[r.author].name }}</td><td>{{ r.time }}</td></tr>
{% else %}<tr><td colspan="5" class="hint">No grade for me yet.</td></tr>{% endfor %}</table></section>
<section><h2>Other records stored on my node</h2>
<p class="hint">These blocks are in my copy of the chain, but they are not addressed to me: I have no key to open them.</p>
<table><tr><th>Block</th><th>Student / course</th><th>Grade</th></tr>
{% for r in rows if not (r.meta and r.meta.student == node.actor) %}<tr><td>#{{ r.block }}</td>
<td><span class="locked">unreadable</span><div class="mono">{{ r.meta_ct[:70] }}...</div></td>
<td><span class="locked">unreadable</span><div class="mono">{{ r.value_ct[:70] }}...</div></td></tr>
{% else %}<tr><td colspan="3" class="hint">Nothing else on the chain.</td></tr>{% endfor %}</table></section>
{% endif %}

{% if node.role == 'registrar' %}
<section><h2>All grades</h2>
<table><tr><th>Block</th><th>Student</th><th>Course</th><th>Grade</th><th>Published by</th><th>Published</th></tr>
{% for r in rows %}<tr><td>#{{ r.block }}</td><td>{{ r.meta.student_name if r.meta else '?' }}</td><td>{{ r.meta.course if r.meta else '?' }}</td>
<td class="grade">{% if r.value %}{{ r.value.grade|fmt }}/{{ r.value.out_of }}{% else %}<span class="locked">cannot decrypt</span>{% endif %}</td><td>{{ actors[r.author].name }}</td><td>{{ r.time }}</td></tr>
{% else %}<tr><td colspan="6" class="hint">No grade on the chain yet.</td></tr>{% endfor %}</table></section>
{% endif %}

{% if node.role == 'dean' %}
<section><h2>Published grades</h2>
<p class="hint">The dean can see which grades were published, but the value is encrypted for the student, the teacher and the registrar only.</p>
<table><tr><th>Block</th><th>Student</th><th>Course</th><th>Grade value</th><th>Published</th></tr>
{% for r in rows %}<tr><td>#{{ r.block }}</td><td>{{ r.meta.student_name if r.meta else '?' }}</td><td>{{ r.meta.course if r.meta else '?' }}</td>
<td>{% if r.value %}{{ r.value.grade|fmt }}/20{% else %}<span class="locked">hidden - no key for the dean</span><div class="mono">{{ r.value_ct[:56] }}...</div>{% endif %}</td><td>{{ r.time }}</td></tr>
{% else %}<tr><td colspan="5" class="hint">No grade on the chain yet.</td></tr>{% endfor %}</table></section>
{% endif %}

<section><h2>Integrity</h2>
<p class="hint">Re-reads this node's chain file from disk and checks every block: SHA-256 hash, link to the previous block, proof of work, miner signature, teacher signature of each grade, one grade per student and course.</p>
<div class="row">
<form method="post" action="{{ url_for('verify') }}" class="inline"><button>Verify my chain</button></form>
<form method="post" action="{{ url_for('repair') }}" class="inline"><button class="sec">Repair from peers</button></form>
</div>
{% if node.role != 'teacher' %}
<h2 style="margin-top:14px">Security tests</h2>
<div class="row">
<form method="post" action="{{ url_for('attack_tamper') }}" class="inline"><button class="warn">Modify a grade in my stored chain</button></form>
<form method="post" action="{{ url_for('attack_forge') }}" class="inline"><button class="warn">Send a fake grade signed as the teacher</button></form>
</div>{% endif %}
</section>
</div><div>

<section><h2>My copy of the blockchain</h2>
{% for b in node.chain|reverse %}<div class="blk {{ 'badblk' if b.index in bad else '' }}"><b>Block #{{ b.index }}</b>{% if b.index == 0 %} (genesis){% else %} &middot; mined by {{ b.miner }} &middot; nonce {{ b.nonce }}{% endif %}
{% if b.index in bad %} &middot; <span class="bad">ALTERED</span>{% endif %}<br>
hash <span class="mono">{{ b.hash }}</span><br>prev <span class="mono">{{ b.previous_hash[:40] }}</span>
{% for tx in b.transactions %}<br>grade tx by <b>{{ tx.author }}</b>, value key wrapped for: {{ tx.value['keys']|sort|join(', ') }}{% endfor %}</div>{% endfor %}
</section>
<section><h2>Node log</h2><div class="log">{% for l in node.logs %}{{ l }}
{% endfor %}</div></section>
</div></main></body></html>"""

ACCENTS = {"teacher": "#2b5a8c", "student": "#2f7d61", "registrar": "#7a4fa0", "dean": "#9a5b13"}


def create_app(node):
    app = Flask(__name__)
    app.jinja_env.filters["fmt"] = lambda g: f"{g:g}"

    @app.get("/")
    def home():
        problems = validate_chain(node.chain)
        return render_template_string(PAGE, node=node, actors=ACTORS, courses=COURSES, rows=node.records(),
                                      difficulty=DIFFICULTY, accent=ACCENTS[node.role], problems=problems, cloud=CLOUD, label=label_of,
                                      bad={i for i, _ in problems})

    # ---------------------------------------------------------- API between nodes
    @app.get("/api/status")
    def status():
        return jsonify(actor=node.actor, role=node.role, length=len(node.chain), last_hash=node.chain[-1].hash)

    @app.get("/api/chain")
    def chain():
        return jsonify(length=len(node.chain), chain=[b.to_dict() for b in node.chain])

    @app.post("/api/block")
    def api_block():
        body = request.get_json()
        code, ans = node.receive_block(Block.from_dict(body["block"]), body.get("from", request.remote_addr))
        return jsonify(ans), code

    # ---------------------------------------------------------- teacher
    @app.post("/publish")
    def publish():
        if node.role != "teacher":
            node.set_notice("err", "Refused: only the teacher can publish grades.")
            return redirect(url_for("home"))
        student, course = request.form["student"], request.form["course"]
        try:
            grade = float(request.form["grade"])
            assert 0 <= grade <= 20
        except (ValueError, AssertionError):
            node.set_notice("err", "Refused: the grade must be a number between 0 and 20.")
            return redirect(url_for("home"))
        rid = record_id(student, course)
        if rid in node.known_ids():
            blk = next(b.index for b in node.chain[1:] for t in b.transactions if t["record_id"] == rid)
            node.set_notice("err", f"Refused: {ACTORS[student]['name']} already has a grade in {course} (block #{blk}).",
                            ["A student can only have one grade per course; a published grade cannot be replaced."])
            node.log(f"publication refused: {student}/{course} already published in block #{blk}")
            return redirect(url_for("home"))
        tx = {"type": "GRADE", "record_id": rid, "author": node.actor,
              "meta": cu.seal({"student": student, "student_name": ACTORS[student]["name"], "course": course},
                              meta_readers(node.actor, student)),
              "value": cu.seal({"grade": grade, "out_of": 20}, value_readers(node.actor, student)),
              "published_at": round(time.time(), 3)}
        tx["signature"] = cu.sign(node.private_key, tx)
        block, dt, results = node.mine_and_broadcast(tx)
        if block is None:
            node.set_notice("err", f"Refused: {dt}")
        else:
            ok = sum(r == "accepted" for r in results.values())
            node.set_notice("ok", f"{ACTORS[student]['name']} - {course}: {grade:g}/20 published in block #{block.index} "
                                  f"(PoW {dt:.2f}s, nonce {block.nonce}) - accepted by {ok}/{len(results)} nodes",
                            [f"{p} :{ACTORS[p]['port']} -> {r}" for p, r in results.items()])
        return redirect(url_for("home"))

    # ---------------------------------------------------------- integrity
    @app.post("/verify")
    def verify():
        disk = node.read_disk() or node.chain
        with node.lock:
            node.chain = disk                       # what is really stored on this node
        problems = validate_chain(disk)
        if problems:
            node.set_notice("err", f"Integrity check FAILED: {len(problems)} altered block(s) detected in my stored chain",
                            [f"Block #{i}: {why}" for i, why in problems] +
                            ["This chain is refused by the other nodes. Use 'Repair from peers' to restore the valid chain."])
            for i, why in problems:
                node.log(f"INTEGRITY ALERT block #{i}: {why}")
        else:
            node.set_notice("ok", f"Integrity check passed: {len(disk)} blocks, every hash, link, proof of work and signature is valid.")
            node.log("integrity check passed")
        return redirect(url_for("home"))

    @app.post("/repair")
    def repair():
        replaced, src, old = node.sync(repair=True, reason="repair")
        if replaced:
            node.set_notice("ok", f"Chain restored from {src}: the corrupted copy was replaced by the longest valid chain ({len(node.chain)} blocks).")
        else:
            node.set_notice("ok" if not validate_chain(node.chain) else "err",
                            "Nothing to repair: my chain is valid and up to date." if not validate_chain(node.chain)
                            else "No valid chain available from the peers.")
        return redirect(url_for("home"))

    # ---------------------------------------------------------- security tests
    @app.post("/attack/tamper")
    def attack_tamper():
        """Simulates someone with access to this node's disk changing a stored grade to 20/20."""
        data = json.loads(node.file.read_text(encoding="utf-8"))
        target = next((d for d in data[1:] if d["transactions"]), None)
        if not target:
            node.set_notice("err", "No grade on the chain to modify.")
            return redirect(url_for("home"))
        tx = target["transactions"][0]
        tx["value"] = cu.seal({"grade": 20, "out_of": 20}, sorted(tx["value"]["keys"]))   # forged value, same readers
        node.file.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
        node.log(f"[test] stored chain file modified: grade of block #{target['index']} replaced by 20/20")
        node.set_notice("err", f"Block #{target['index']} modified in {node.file.name}: grade replaced by an encrypted 20/20.",
                        ["Click 'Verify my chain' to run the integrity check."])
        return redirect(url_for("home"))

    @app.post("/attack/forge")
    def attack_forge():
        """This actor builds a grade 20/20 for itself, writes author='teacher' but can only sign with its own key."""
        me = node.actor if node.role == "student" else "abderahmen"
        course = next(c for c in COURSES if record_id(me, c) not in node.known_ids())
        tx = {"type": "GRADE", "record_id": record_id(me, course), "author": "teacher",
              "meta": cu.seal({"student": me, "student_name": ACTORS[me]["name"], "course": course}, meta_readers("teacher", me)),
              "value": cu.seal({"grade": 20, "out_of": 20}, value_readers("teacher", me)),
              "published_at": round(time.time(), 3)}
        tx["signature"] = cu.sign(node.private_key, tx)          # not the teacher's key
        last = node.chain[-1]
        block = Block(last.index + 1, last.hash, [tx], miner=node.actor)
        block.proof_of_work(DIFFICULTY)                          # valid proof of work, valid miner signature
        block.miner_signature = cu.sign(node.private_key, block.hash)
        results = node.broadcast(block)
        node.log(f"[test] fake block #{block.index} (20/20 {me} {course}, author=teacher) sent to all nodes")
        refused = sum(r.startswith("REFUSED") for r in results.values())
        node.set_notice("err" if refused else "ok",
                        f"Fake grade 20/20 in {course} signed with {node.actor}'s key but claiming author 'teacher': "
                        f"refused by {refused}/{len(results)} nodes",
                        [f"{p} :{ACTORS[p]['port']} -> {r}" for p, r in results.items()])
        return redirect(url_for("home"))

    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--actor", required=True, choices=list(ACTORS))
    a = ap.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    n = Node(a.actor)
    print(f"Node '{a.actor}' ({n.name}, {n.role}) - {url_of(a.actor)}", flush=True)
    app = create_app(n)
    threading.Timer(0.5, n.start).start()       # start syncing once the web server is listening
    port = int(os.environ.get("PORT", n.port))     # Render gives the port in $PORT
    app.run(host="0.0.0.0" if CLOUD else "127.0.0.1", port=port, threaded=True)
