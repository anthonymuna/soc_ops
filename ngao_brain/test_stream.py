import os
import asyncio
from agent import get_agent_executor, QWEN_BASE_URL, QWEN_API_KEY
from prompts import CHAT_SYSTEM_PROMPT

async def main():
    agent_executor = get_agent_executor(CHAT_SYSTEM_PROMPT)
    async for event in agent_executor.astream_events(
        {"input": "What are the latest critical alerts?", "chat_history": []},
        version="v1"
    ):
        kind = event["event"]
        if kind == "on_chat_model_stream":
            content = event["data"]["chunk"].content
            if content:
                print(f"Token: {content}", end="", flush=True)
        elif kind == "on_tool_start":
            print(f"\n[Tool Started] {event['name']} with input {event['data'].get('input')}")
        elif kind == "on_tool_end":
            print(f"\n[Tool Ended] {event['name']}")

if __name__ == "__main__":
    asyncio.run(main())
