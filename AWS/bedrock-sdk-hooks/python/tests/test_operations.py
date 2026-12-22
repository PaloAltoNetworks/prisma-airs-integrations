"""The operations the hook covers: the four model invocations, plus StartAsyncInvoke (prompt only: its output goes to
S3). boto3 cannot call bidirectional streams at all, and other operations are left untouched."""
import pytest

from conftest import INJECTION, MODEL, H, log_records, user

ASYNC_OUTPUT = {"s3OutputDataConfig": {"s3Uri": "s3://example-bucket/out/"}}


def test_start_async_invoke_is_scanned_before_it_is_sent(bedrock, airs):
    client, fake = bedrock()
    fake.json({"invocationArn": "arn:aws:bedrock:us-east-1:111122223333:async-invoke/abc"})
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.start_async_invoke(modelId=MODEL, outputDataConfig=ASYNC_OUTPUT, modelInput={
            "taskType": "TEXT_VIDEO", "textToVideoParams": {"text": INJECTION}})
    assert blocked.value.leg == "prompt"
    assert fake.sent == []


def test_start_async_invoke_has_a_prompt_leg_only(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    fake.json({"invocationArn": "arn:aws:bedrock:us-east-1:111122223333:async-invoke/abc"})
    reply = client.start_async_invoke(modelId=MODEL, outputDataConfig=ASYNC_OUTPUT, modelInput={
        "taskType": "MULTI_SHOT_MANUAL", "multiShotManualParams": {"shots": [{"text": "a red barn"},
                                                                             {"text": "at sunset"}]}})
    assert reply["invocationArn"].endswith("/abc")
    assert [c.get("prompt") for c in airs.contents()] == ["a red barn\nat sunset"]
    assert airs.bodies()[0]["metadata"]["ai_model"] == MODEL
    assert [r["leg"] for r in log_records(caplog)] == ["prompt"]


def test_start_async_invoke_with_an_image_follows_the_unscannable_posture(bedrock, airs):
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.start_async_invoke(modelId=MODEL, outputDataConfig=ASYNC_OUTPUT, modelInput={
            "taskType": "TEXT_VIDEO", "textToVideoParams": {
                "text": "animate this", "images": [{"format": "png", "source": {"bytes": "iVBORw0KGgo="}}]}})
    assert blocked.value.verdict["category"] == "unscannable"
    assert airs.requests == [] and fake.sent == []


def test_boto3_cannot_call_bidirectional_streams(bedrock):
    client, _ = bedrock()
    assert not hasattr(client, "invoke_model_with_bidirectional_stream")


def test_other_operations_are_left_untouched(bedrock, airs):
    client, fake = bedrock()
    fake.json({"inputTokens": 3})
    client.count_tokens(modelId=MODEL, input={"converse": {"messages": [user("count me")]}})
    assert airs.requests == []


def test_start_async_invoke_in_respond_mode_returns_an_empty_invocation_arn(bedrock, airs):
    client, fake = bedrock(on_block="respond")
    reply = client.start_async_invoke(modelId=MODEL, outputDataConfig=ASYNC_OUTPUT, modelInput={
        "taskType": "TEXT_VIDEO", "textToVideoParams": {"text": INJECTION}})
    assert reply["invocationArn"] == "" and reply["ResponseMetadata"]["PrismaAirs"]["blocked"] is True
    assert fake.sent == []
