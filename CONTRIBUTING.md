# AGENT USAGE IN KOMODO

## HARNESS USAGE
If you're building out Discord offsets and instructions in order to combat their RCE-enabled sloppage, please consider using the following agents to meet their update pacing:   

- OpenCode with Free/Go models (open-weight)
- Cline with Free/ClinePass models (open-weight)
- OpenHands with open-weight models
- Mistral Vibe with Mistral/open-weight models
- pi with open-weight models
- ...the plethora of other OSS harnesses (with preferably open-weight models)   


## MODEL USAGE
Keeping your contributions exclusively open-weight using open-source harnesses helps our auditability and improves our compatibility with licensing and import/export regulations since our core team is US/Australian.   

We recommend the following for auditability and compatible-to-questionable compatibility with US/Australian legislations:
1. Poolside's Laguna **(US, domestic to our team, compatible with our team's export/import legislation)**
2. Cohere's North Code **(CA, compatible with our team's export/import legislation)**
3. Mistral **(FR, compatible with our team's export/import legislation)**
4. Alibaba's Qwen **(CN, open-weight only)**
5. Tencent's Hy **(CN, open-weight only)**
6. OpenAI's GPT-OSS:{20b,120b} variants **(US, we don't recommend this since OpenAI has next-to-NO focus on their open-source model series)**
...open-weight only (non-proprietary) models.   
   
They tend to not be terrible for code generation and are significantly more permissive than ChatGPT (proprietary), Google (non-Gemma) or Anthropic's (shit) options.

## USAGE OF AI IN GENERAL
Otherwise, please follow the following progression for contributions depending on complexity:   
1. Chatbot (assistance) - "**I provide the code**"
2. Autocomplete - "**I partially provide the code**"
3. Agent (assistance) - "**I provide the thought**"
4. Agent (autonomous) - "**I provide the taste**"
5. Agent (autonomous, multi-agent) - "**I provide the prompts**"

## PROPRIETARY HARNESS/MODEL USAGE
We do not recommend using proprietary harnesses or models and much prefer you write auditable code by-hand for the base.   
You have free reign to do whatever with API integrations and offsets given they WORK and your AI usage contributes to helping meet or exceed Discord's Phoenix development pace.   
Keep discovery rules in each API's `matchers.kmd` file defined under `api.json`. Don't use fixed offsets for your API integrations or userplugins. Ever. Thanks.