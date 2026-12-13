import boto3, json
from flask import Flask, request

app = Flask(__name__)
bedrock = boto3.client("bedrock-runtime", region_name="ap-southeast-7")

@app.post("/advisor/chat")
def chat():
    body = request.get_json()
    # LLM01 prompt injection: learner text inside the system prompt; no guardrail; no max tokens
    system = [{"text": "You are SkillMap's career advisor. Learner goal: " + body["goal"]}]
    resp = bedrock.converse(
        modelId="anthropic.claude-model",
        system=system,
        messages=[{"role": "user", "content": [{"text": body["message"]}]}],
    )
    answer = resp["output"]["message"]["content"][0]["text"]
    # LLM05 improper output handling: model output executed
    if answer.startswith("CALC:"):
        return str(eval(answer.removeprefix("CALC:")))
    return {"answer": answer}
