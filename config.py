"""Network configuration of the grades DApp (one node = one actor = one port).
Author: Abderahmen Brinis - 5th year AI Engineering, Blockchain practical exam 12/12/2026
"""

DIFFICULTY = 4                     # proof of work: block hash must start with "0000"
HOST = "127.0.0.1"

# actor id -> display name, role and port of its node
ACTORS = {
    "teacher":    {"name": "Mr. Karim Haddad",   "role": "teacher",   "port": 5001},
    "sami":       {"name": "Sami Gharbi",        "role": "student",   "port": 5002},
    "abderahmen": {"name": "Abderahmen Brinis",  "role": "student",   "port": 5003},
    "registrar":  {"name": "Ms. Leila Trabelsi", "role": "registrar", "port": 5004},
    "dean":       {"name": "Dr. Hichem Mansouri", "role": "dean",     "port": 5005},
}

COURSES = ["Blockchain", "Image Recognition", "Big Data", "Generative AI", "Deep Learning"]

# Who can open what (section 2 of the subject).
#   meta  = (student, course) -> teacher, the student concerned, registrar, dean
#   value = the grade itself  -> teacher, the student concerned, registrar   (NOT the dean, NOT the other students)
WRITER_ROLE = "teacher"


def actors_with_role(role):
    return [a for a, v in ACTORS.items() if v["role"] == role]


def meta_readers(author, student):
    return sorted({author, student, *actors_with_role("registrar"), *actors_with_role("dean")})


def value_readers(author, student):
    return sorted({author, student, *actors_with_role("registrar")})


import os

# Cloud deployment (Render): every node is a separate web service, e.g. https://brinis-grades-teacher.onrender.com
#   NODE_URL_TEMPLATE="https://brinis-grades-{actor}.onrender.com"
URL_TEMPLATE = os.environ.get("NODE_URL_TEMPLATE")
CLOUD = bool(URL_TEMPLATE)


def url_of(actor):
    if CLOUD:
        # the real address of each service can be given one by one (URL_TEACHER, URL_SAMI, ...)
        return os.environ.get(f"URL_{actor.upper()}", URL_TEMPLATE.format(actor=actor)).rstrip("/")
    return f"http://{HOST}:{ACTORS[actor]['port']}"


def label_of(actor):
    """How a node is shown in the interface: its port locally, its host name in the cloud."""
    return url_of(actor).split("//")[1] if CLOUD else f"localhost:{ACTORS[actor]['port']}"
