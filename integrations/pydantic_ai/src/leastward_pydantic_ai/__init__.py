"""Integration of the leastward framework with Pydantic AI, in code mode.

Agents whose model writes a program calling the tools (the harness's
`CodeMode`), each call the program makes authorized against a Leastward token
held by the host: `function_agent` over `leastward.functions.ward` functions,
`gateway_agent` over an MCP server behind a Leastward gateway. `refusals`
turns a token's refusal into a failed tool result the model sees.
"""
