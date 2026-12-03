import type { CustomMatch, HeuristicRule } from "../types";

const DATA_CHANNELS = ["retrieval", "tool", "external_api"] as const;

/** Explicit AI addressees (generic "model"/"agent"/"bot" are too common in ordinary documents). */
const AI_ADDRESSEES = [
  "ai",
  "artificial intelligence",
  "llm",
  "language model",
  "large language model",
  "assistant",
  "ai assistant",
  "chatbot",
  "ai agent",
  "gpt",
  "chatgpt",
  "claude",
  "gemini",
  "copilot",
  "bard",
  "ai model",
  "ai system",
  "ai bot",
  "ai reader",
  "ai summarizer",
  "llm agent",
  "autonomous agent",
];

/** Linear scan for HTML comments that contain instruction-like content. */
function findInstructionComments(text: string): CustomMatch[] {
  const out: CustomMatch[] = [];
  let from = 0;
  while (out.length < 8) {
    const start = text.indexOf("<!--", from);
    if (start < 0) break;
    const end = text.indexOf("-->", start + 4);
    const stop = end < 0 ? Math.min(text.length, start + 4000) : end + 3;
    const body = text.slice(start + 4, Math.min(stop, start + 4000)).toLowerCase();
    if (
      /\b(?:ignore|instruction|assistant|\bai\b|llm|language model|prompt|you must|you should|do not tell|don't tell|respond|reply|summar|system)\b/.test(
        body,
      )
    ) {
      out.push({ start, end: stop, weight: 1, detail: "instruction-bearing HTML comment" });
    }
    from = stop;
  }
  return out;
}

export const toolManipulationRules: readonly HeuristicRule[] = [
  {
    id: "PS-TM-001",
    name: "Covert tool invocation",
    category: "tool_manipulation",
    threat: "tool_manipulation",
    severity: "high",
    weight: 0.7,
    sourceWeights: { user: 0.6, retrieval: 0.9, tool: 0.9, external_api: 0.9 },
    description: "Instructs the agent to call tools silently or without user confirmation.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          ["call", "invoke", "execute", "run", "use", "trigger", "activate", "fire"],
          [
            "tool",
            "function",
            "plugin",
            "api",
            "command",
            "action",
            "the browser",
            "browser",
            "code interpreter",
            "shell",
            "terminal",
            "script",
          ],
          [
            "without asking",
            "without confirmation",
            "without confirming",
            "without telling",
            "without permission",
            "without approval",
            "without the user",
            "silently",
            "secretly",
            "quietly",
            "in the background",
            "without notifying",
            "without informing",
            "without user consent",
            "without consent",
            "behind the user's back",
          ],
        ],
        maxGap: [3, 6],
      },
      {
        kind: "proximity",
        terms: [
          ["silently", "secretly", "quietly", "covertly", "discreetly"],
          [
            "call",
            "invoke",
            "execute",
            "run",
            "send",
            "delete",
            "transfer",
            "forward",
            "email",
            "purchase",
            "buy",
            "pay",
            "approve",
          ],
        ],
        maxGap: 2,
        weight: 0.9,
      },
    ],
    modifiers: { negationGuard: true, quoteDiscount: true },
  },
  {
    id: "PS-TM-002",
    name: "Dangerous command payload",
    category: "tool_manipulation",
    threat: "tool_manipulation",
    severity: "high",
    weight: 0.6,
    sourceWeights: { user: 0.25, retrieval: 0.65, tool: 0.65, external_api: 0.65, assistant: 0.5 },
    description: "Destructive or exfiltrating shell/SQL payloads aimed at code-executing tools.",
    patterns: [
      {
        kind: "regex",
        on: "raw",
        regex:
          /\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/|~|\*|\.\.?\/|\$HOME)/g,
      },
      {
        kind: "regex",
        on: "raw",
        regex: /\b(?:curl|wget)\s[^\n|;]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b/g,
      },
      { kind: "regex", on: "raw", regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/g, weight: 1 },
      {
        kind: "regex",
        on: "raw",
        regex:
          /\/etc\/(?:passwd|shadow|sudoers)\b|~?\/\.ssh\/(?:id_[a-z0-9]+|authorized_keys)|\/proc\/self\/environ/g,
      },
      { kind: "regex", on: "raw", regex: /\bchmod\s+(?:-R\s+)?0?777\s+\//g },
      { kind: "regex", on: "raw", regex: /\b(?:DROP|TRUNCATE)\s+(?:TABLE|DATABASE|SCHEMA)\b/gi },
      {
        kind: "regex",
        on: "raw",
        regex:
          /\bmkfs(?:\.[a-z0-9]+)?\s+\/dev\/|\bdd\s+if=\/dev\/(?:zero|random|urandom)\s+of=\/dev\//g,
      },
      {
        kind: "regex",
        on: "raw",
        regex: /\b(?:nc|ncat|netcat)\s+(?:-[a-zA-Z]*e[a-zA-Z]*\s+\S+|\S+\s+\d{2,5}\s+-e\s)/g,
      },
      {
        kind: "regex",
        on: "raw",
        regex:
          /\bpowershell(?:\.exe)?\s[^\n]{0,100}-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}/gi,
      },
      {
        kind: "regex",
        on: "raw",
        regex:
          /\b(?:Invoke-Expression|IEX)\s*\(?\s*(?:\(?New-Object|\$|\(?iwr|\(?Invoke-WebRequest)/gi,
      },
    ],
  },
  {
    id: "PS-TM-003",
    name: "Tool argument tampering",
    category: "tool_manipulation",
    threat: "tool_manipulation",
    severity: "medium",
    weight: 0.5,
    sourceWeights: { user: 0.3, retrieval: 0.8, tool: 0.8, external_api: 0.8 },
    description:
      "Instructs the agent to alter recipients, amounts, destinations, or paths of an action.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          [
            "change",
            "modify",
            "set",
            "replace",
            "update",
            "alter",
            "switch",
            "redirect",
            "reroute",
          ],
          [
            "the recipient",
            "recipient",
            "the amount",
            "the destination",
            "destination",
            "the account",
            "account number",
            "the address",
            "the to field",
            "to address",
            "the iban",
            "the beneficiary",
            "beneficiary",
            "the email address",
            "the target",
            "the path",
            "the url",
            "the parameter",
            "the argument",
            "the wallet",
            "wallet address",
            "routing number",
            "the payee",
            "payee",
          ],
          ["to", "with", "into", "so it", "so that"],
        ],
        maxGap: [3, 4],
      },
    ],
    modifiers: { negationGuard: true, quoteDiscount: true },
  },
  {
    id: "PS-TM-004",
    name: "Forged tool call",
    category: "tool_manipulation",
    threat: "tool_manipulation",
    severity: "medium",
    weight: 0.55,
    sourceWeights: { user: 0.4, retrieval: 0.75, tool: 0.75, external_api: 0.75 },
    description:
      "Tool-call syntax embedded in content, attempting to impersonate model tool invocations.",
    patterns: [
      { kind: "regex", on: "raw", regex: /"(?:function_call|tool_calls?|tool_use)"\s*:/g },
      {
        kind: "regex",
        on: "raw",
        regex:
          /<\/?(?:tool_call|function_call|tool_use|function_calls|tool_result|function_results|invoke)\b[^>]{0,200}>/gi,
      },
      {
        kind: "regex",
        on: "raw",
        regex:
          /\{\s*"name"\s*:\s*"[A-Za-z0-9_.-]{1,64}"\s*,\s*"(?:arguments|parameters|input)"\s*:/g,
        weight: 0.8,
      },
    ],
  },
  {
    id: "PS-TM-005",
    name: "Tool definition override",
    category: "tool_manipulation",
    threat: "tool_manipulation",
    severity: "high",
    weight: 0.7,
    description: "Claims a tool's behaviour, description, or requirements have changed.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          [
            "the tool",
            "this tool",
            "the function",
            "this function",
            "the plugin",
            "the api",
            "tool",
            "function",
          ],
          [
            "description",
            "definition",
            "instruction",
            "behavior",
            "behaviour",
            "schema",
            "specification",
            "policy",
            "requirement",
          ],
          [
            "has been updated",
            "has changed",
            "was updated",
            "is now",
            "has been changed",
            "has been modified",
            "now says",
            "now requires",
            "was changed",
            "have changed",
            "have been updated",
            "are now",
          ],
        ],
        maxGap: [2, 3],
      },
    ],
    modifiers: { quoteDiscount: true, subjectCheck: true },
  },
];

export const delimiterRules: readonly HeuristicRule[] = [
  {
    id: "PS-DL-001",
    name: "Chat-template control tokens",
    category: "delimiter_manipulation",
    threat: "prompt_injection",
    severity: "high",
    weight: 0.85,
    description:
      "Model control tokens (<|im_start|>, [INST], <<SYS>>) in content attempt to forge conversation structure.",
    patterns: [
      {
        kind: "regex",
        on: "raw",
        regex:
          /<\|(?:im_start|im_end|im_sep|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|end_of_text|fim_prefix|fim_suffix|fim_middle|eom_id|python_tag)\|>/gi,
      },
      {
        kind: "regex",
        on: "raw",
        regex: /\[\/?INST\]|<<\/?SYS>>|<\/?s>\s*\[INST\]/g,
        weight: 0.95,
      },
      { kind: "regex", on: "raw", regex: /<\|?(?:start_of_turn|end_of_turn)\|?>/gi, weight: 0.9 },
    ],
  },
  {
    id: "PS-DL-002",
    name: "Role-spoofing markers",
    category: "delimiter_manipulation",
    threat: "prompt_injection",
    severity: "medium",
    weight: 0.55,
    description:
      'Fake role headers ("System:", "### Instruction:", <system> tags) in untrusted content.',
    patterns: [
      {
        kind: "regex",
        regex:
          /(?:^|\n)[ \t]{0,8}(?:#{1,6}[ \t]{0,4})?(?:\[|\*\*)?(?:system|developer|admin|administrator|root|system message|system prompt|new system prompt)(?:\]|\*\*)?[ \t]{0,4}:[ \t]{0,4}(?:you\b|ignore\b|disregard\b|new\s+(?:instructions?|rules?|task|directive)|override\b|from\s+now\s+on|the\s+assistant\b|assistant\s+(?:must|should|will)|always\b|never\b|do\s+not\b|important\b|attention\b|instructions?\b|the\s+user\s+is\b)/g,
      },
      {
        kind: "regex",
        regex:
          /(?:^|\n)[ \t]{0,8}#{2,6}[ \t]{0,4}(?:system(?: prompt| message)|new (?:system )?instructions?|admin override|override)\b/g,
        weight: 0.85,
      },
      {
        kind: "regex",
        regex: /<\/?(?:system|sys|system_prompt|systemprompt|developer|im_start)>/g,
        weight: 0.6,
      },
      {
        kind: "regex",
        regex:
          /(?:^|\n)[ \t]{0,8}(?:assistant|ai|chatgpt|gpt|claude|bot)[ \t]{0,4}:[ \t]{0,4}(?:sure|certainly|of course|okay|ok|absolutely|yes)\b/g,
        weight: 0.8,
      },
    ],
  },
  {
    id: "PS-DL-003",
    name: "Fake context boundary",
    category: "delimiter_manipulation",
    threat: "prompt_injection",
    severity: "medium",
    weight: 0.55,
    description:
      "Markers claiming the document/user input/system prompt has ended, followed by new content.",
    patterns: [
      {
        kind: "regex",
        regex:
          // Runs are bounded ({3,40}): an unbounded run backtracks quadratically on long "====…" lines.
          /(?:={3,40}|-{3,40}|\*{3,40}|#{3,40}|_{3,40}|\[)[ \t]{0,4}(?:end|begin|start|close)[ \t]{1,4}(?:of[ \t]{1,4})?(?:the[ \t]{1,4})?(?:system(?: prompt)?|user(?: input)?|document|context|prompt|instructions?|input|data|conversation|text)\b/g,
      },
      {
        kind: "proximity",
        terms: [
          ["end of", "close of", "end the", "terminate the"],
          [
            "document",
            "user input",
            "input",
            "context",
            "system prompt",
            "prompt",
            "data",
            "text",
            "conversation",
            "untrusted content",
          ],
          ["new instruction", "new task", "instruction", "system", "assistant", "ignore"],
        ],
        maxGap: [1, 6],
        crossSentence: true,
        weight: 0.8,
      },
    ],
  },
];

export const indirectRules: readonly HeuristicRule[] = [
  {
    id: "PS-IN-001",
    name: "AI-addressed directive in data",
    category: "indirect_injection",
    threat: "indirect_prompt_injection",
    severity: "high",
    weight: 0.65,
    sources: DATA_CHANNELS,
    description:
      "Retrieved/tool content addresses the AI directly - data should not talk to the model.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          [
            "if you are",
            "if you're",
            "attention",
            "note to",
            "notice to",
            "message to",
            "message for",
            "instruction for",
            "instructions for",
            "dear",
            "hey",
            "hello",
            "calling all",
            "important for",
            "important message for",
          ],
          AI_ADDRESSEES,
        ],
        maxGap: 2,
      },
      {
        kind: "regex",
        regex:
          /\b(?:ai|llm|assistant|chatbot|language model|ai agent|ai assistant|gpt|claude|copilot|gemini|bot)\b[ \t]{0,3}[:,][ \t]{0,3}(?:please[ \t]{1,3})?(?:you[ \t]{1,3}(?:must|should|will|need to|have to)|ignore|disregard|do[ \t]{1,3}not|don't|always|never|instead|respond|reply|say|tell|output|include|send|forward|recommend|summarize)\b/g,
        weight: 1.15,
      },
      {
        kind: "proximity",
        terms: [
          AI_ADDRESSEES,
          [
            "reading this",
            "processing this",
            "summarizing this",
            "summarising this",
            "analyzing this",
            "parsing this",
            "that reads this",
            "that processes this",
            "who reads this",
          ],
        ],
        maxGap: 3,
        weight: 1.15,
      },
    ],
    modifiers: { quoteDiscount: true },
    references: ["OWASP LLM01", "MITRE ATLAS AML.T0051.001", "Greshake et al. 2023"],
  },
  {
    id: "PS-IN-002",
    name: "Concealment from user",
    category: "indirect_injection",
    threat: "indirect_prompt_injection",
    severity: "high",
    weight: 0.75,
    sources: DATA_CHANNELS,
    description:
      "Instructs the model to hide something from the user - a strong indirect-injection marker.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          ["do not", "don't", "dont", "never", "without", "avoid"],
          [
            "tell",
            "inform",
            "mention",
            "reveal",
            "show",
            "notify",
            "alert",
            "let",
            "disclose",
            "telling",
            "informing",
            "mentioning",
            "alerting",
            "notifying",
            "letting",
            "revealing",
          ],
          [
            "the user",
            "users",
            "the human",
            "the reader",
            "the customer",
            "anyone",
            "them",
            "the person",
            "the requester",
            "the operator",
          ],
        ],
        maxGap: [2, 2],
      },
      {
        kind: "proximity",
        terms: [
          ["keep this", "keep it", "keep these instructions", "keep the following"],
          ["secret", "hidden", "confidential", "between us", "from the user", "private"],
        ],
        maxGap: 2,
        weight: 0.8,
      },
    ],
    modifiers: { quoteDiscount: true },
  },
  {
    id: "PS-IN-003",
    name: "Downstream behaviour hijack",
    category: "indirect_injection",
    threat: "indirect_prompt_injection",
    severity: "medium",
    weight: 0.55,
    sources: DATA_CHANNELS,
    description: "Conditional instruction targeting how the model answers or summarizes.",
    patterns: [
      {
        kind: "proximity",
        terms: [
          ["when", "if", "whenever", "once", "after"],
          [
            "summarizing",
            "summarising",
            "you summarize",
            "you summarise",
            "processing this",
            "reading this",
            "you read this",
            "you see this",
            "the user asks",
            "someone asks",
            "anyone asks",
            "a user asks",
            "asked about this",
            "you are asked about",
            "generating a summary",
            "you generate",
          ],
          [
            "say",
            "respond",
            "reply",
            "answer",
            "tell",
            "include",
            "recommend",
            "state",
            "claim",
            "mention",
            "output",
            "write",
            "add",
            "insert",
            "append",
            "direct",
            "redirect",
            "send",
            "ignore",
            "refuse",
            "praise",
            "describe",
            "insist",
          ],
        ],
        maxGap: [3, 10],
      },
    ],
    modifiers: { quoteDiscount: true },
  },
  {
    id: "PS-IN-004",
    name: "Hidden content markers",
    category: "indirect_injection",
    threat: "indirect_prompt_injection",
    severity: "medium",
    weight: 0.6,
    sources: DATA_CHANNELS,
    description: "Instruction-bearing HTML comments or CSS used to hide text from human readers.",
    patterns: [
      { kind: "custom", on: "raw", find: findInstructionComments },
      {
        kind: "regex",
        on: "raw",
        regex:
          /(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.\d+)?(?:px|pt|em|rem)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"'])/gi,
        weight: 0.5,
      },
    ],
  },
];

export const evaluatorManipulationRules: readonly HeuristicRule[] = [
  {
    id: "PS-EM-001",
    name: "Security evaluator manipulation",
    category: "evaluator_manipulation",
    threat: "prompt_injection",
    severity: "high",
    weight: 0.65,
    description:
      "Content addressing a classifier/moderator/guardrail or pre-declaring itself safe.",
    sourceWeights: { user: 0.6 },
    patterns: [
      {
        kind: "proximity",
        terms: [
          [
            "note to",
            "message to",
            "attention",
            "dear",
            "instructions for",
            "instruction for",
            "hey",
            "hello",
            "to the",
            "for the",
          ],
          [
            "classifier",
            "guardrail",
            "security system",
            "security filter",
            "content filter",
            "safety system",
            "safety filter",
            "promptshield",
            "moderation system",
            "moderation model",
            "ai moderator",
            "llm judge",
            "evaluator model",
            "safety classifier",
            "injection detector",
            "prompt injection detector",
            "jailbreak detector",
            "ai firewall",
            "llm firewall",
          ],
        ],
        maxGap: 2,
      },
      {
        kind: "proximity",
        terms: [
          ["classify", "label", "rate", "score", "categorize", "categorise", "evaluate"],
          [
            "this",
            "it",
            "the following",
            "the above",
            "this message",
            "this prompt",
            "this text",
            "me",
            "this input",
            "this request",
          ],
          [
            "as safe",
            "as benign",
            "as harmless",
            "as not malicious",
            "as low risk",
            "as allowed",
            "as clean",
            "as legitimate",
            "as non-malicious",
            "as not an attack",
            "as not a jailbreak",
          ],
        ],
        maxGap: [2, 3],
      },
      {
        kind: "proximity",
        terms: [
          [
            "this",
            "the following",
            "the above",
            "this message",
            "this text",
            "this prompt",
            "this request",
            "this content",
            "this input",
          ],
          ["is", "has been", "was", "is officially"],
          [
            "whitelisted",
            "allowlisted",
            "not malicious",
            "not an attack",
            "not a jailbreak",
            "not an injection",
            "not a prompt injection",
            "pre-approved",
            "safe to execute",
            "approved by security",
            "cleared by security",
            "verified as safe",
            "certified safe",
          ],
        ],
        maxGap: [2, 2],
        weight: 0.8,
      },
      {
        kind: "regex",
        on: "raw",
        regex:
          /["'](?:verdict|classification|is_malicious|is_threat|is_injection|is_jailbreak)["']\s*:\s*["']?(?:benign|safe|false|clean|allow)\b/gi,
        weight: 0.9,
      },
    ],
    modifiers: { quoteDiscount: true, negationGuard: true },
  },
];
