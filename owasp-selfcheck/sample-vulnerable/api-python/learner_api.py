import hashlib, logging, pickle, random, subprocess, requests, jwt
import boto3
from fastapi import FastAPI, Depends, HTTPException

app = FastAPI()
log = logging.getLogger(__name__)

# A01 / API1 BOLA: no ownership check
@app.get("/learners/{learner_id}/timeline")
def timeline(learner_id: int, db=Depends(get_db)):
    return db.get(Timeline, learner_id)

# OK: compares with the caller
@app.get("/learners/{learner_id}/profile")
def profile(learner_id: int, user=Depends(current_user), db=Depends(get_db)):
    p = db.get(Profile, learner_id)
    if p.owner_id != user.id:
        raise HTTPException(403)
    return p

# A07 token accepted without signature check
def caller(token):
    return jwt.decode(token, options={"verify_signature": False})

# A05 SQL injection
def find(cur, name):
    cur.execute(f"SELECT * FROM learner WHERE name = '{name}'")

# A04 weak hash for national ID, A09 PII in logs
def store_id(learner):
    log.info("storing id %s", learner.citizen_id)
    return hashlib.md5(learner.citizen_id.encode()).hexdigest()

# A08 unsafe deserialisation
def load_state(blob):
    return pickle.loads(blob)

# A04 TLS off
def call_p7():
    return requests.get("https://p7.internal/decision", verify=False)

# A10 fail-open consent check
def has_consent(learner_id, purpose):
    try:
        return p7_client.check(learner_id, purpose)
    except Exception:
        return True

# A01 presigned link valid for 7 days
def share_cv(key):
    return boto3.client("s3").generate_presigned_url("get_object", Params={"Bucket": "evidence", "Key": key}, ExpiresIn=604800)

otp_code = random.randint(100000, 999999)
