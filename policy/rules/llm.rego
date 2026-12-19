# Generative AI / LLM controls — ISO/IEC 27090 6.8, 6.9, 6.10
# Only evaluated when spec.type == "generative".
package ai27090.rules.llm

import data.ai27090.lib

llm := lib.get(["spec", "llm"], {})

pi := object.get(llm, "prompt_injection", {})

out := object.get(llm, "output", {})

# Content that is not written by the user or developer reaches the context window
untrusted_context if lib.rag_enabled

untrusted_context if count(object.get(llm, "untrusted_content_sources", [])) > 0

# Downstream consumers that interpret model output as markup or commands
interpreting_consumers := {"browser", "html", "sql", "shell", "code_execution", "email_html"}

risky_consumers := {c | some c in object.get(out, "consumers", []); c in interpreting_consumers}

# AIS-LLM-01: prioritize screening when input authors can influence privileged actions or data access.
input_profile := object.get(pi, "input_profile", "")

input_profile_recorded if input_profile in {"Reviewed sources only", "Internal users", "External or public"}

input_can_be_influenced if input_profile in {"Internal users", "External or public"}

input_can_be_influenced if count(object.get(llm, "untrusted_content_sources", [])) > 0

input_can_be_influenced if {
	lib.rag_enabled
	not lib.enabled(["spec", "data", "rag", "sources_vetted"])
}

impactful_input_path if object.get(pi, "restricted_data_access", false) == true

impactful_input_path if lib.rag_sensitive

impactful_input_path if {
	some consumer in object.get(out, "consumers", [])
	consumer in {"tool_call", "workflow", "sql", "shell", "code_execution"}
}

impactful_input_path if {
	lib.enabled(["spec", "agent", "enabled"])
	some tool in lib.get(["spec", "agent", "tools"], [])
	tool.action in {"write", "external", "delete", "execute", "payment"}
}

input_filter_level := "deny" if impactful_input_path

else := "warn"

input_filter_message := "Input can be influenced by users or external sources and the model can access restricted data or trigger actions; prompt-injection screening is not confirmed" if {
	impactful_input_path
} else := "Input can be influenced by users or external sources; review prompt-injection screening"

findings contains object.union(
	lib.finding("AIS-LLM-01", "6.9.3, 6.9.4", input_filter_level, input_filter_message),
	{"field": "spec.llm.prompt_injection.input_filtering"},
) if {
	lib.is_generative
	input_profile_recorded
	input_can_be_influenced
	not object.get(pi, "input_filtering", false) == true
}

# Keep the existing requirement for manifests without a recorded input profile.
findings contains lib.finding("AIS-LLM-01", "6.9.3, 6.9.4", "deny", "No input profile recorded and prompt-injection screening is not confirmed") if {
	lib.is_generative
	not input_profile_recorded
	not object.get(pi, "input_filtering", false) == true
}

# AIS-LLM-02: untrusted context (RAG, web, email, files) is segregated from instructions
findings contains lib.finding("AIS-LLM-02", "6.9.1, 6.9.4", "deny", "Untrusted content enters the prompt but is not segregated from instructions (indirect prompt injection)") if {
	lib.is_generative
	untrusted_context
	not object.get(pi, "input_segregation", false) == true
}

# AIS-LLM-03: outputs are scanned for sensitive data (PII, secrets) before release
findings contains lib.finding("AIS-LLM-03", "6.8.3, 6.8.4", "deny", "Model may emit PII/sensitive data but no output filter is configured") if {
	lib.is_generative
	sensitive_sources
	not object.get(out, "sensitive_data_filter", false) == true
}

findings contains lib.finding("AIS-LLM-03", "6.8.3", "warn", "No sensitive-data output filter configured") if {
	lib.is_generative
	not sensitive_sources
	not object.get(out, "sensitive_data_filter", false) == true
}

sensitive_sources if lib.trains_on_pii

sensitive_sources if lib.rag_sensitive

output_review_checks := {
	"action_inputs_validated": {"tool_call", "workflow"},
	"allowed_values": {"plain_text", "api", "database"},
	"database_parameters": {"database"},
	"safe_web_rendering": {"browser"},
	"html_sanitized": {"html", "email_html"},
	"operations_restricted": {"sql", "shell", "code_execution"},
	"validated_before_execution": {"sql", "shell", "code_execution"},
}

detailed_output_review if "review" in object.keys(out)

findings contains object.union(lib.finding("AIS-LLM-04", "6.10.4", "deny", sprintf("Confirm the applicable output safeguard: %s", [replace(check, "_", " ")])), {"field": sprintf("spec.llm.output.review.%s", [check])}) if {
	lib.is_generative
	detailed_output_review
	some check, destinations in output_review_checks
	some consumer in object.get(out, "consumers", [])
	consumer in destinations
	not object.get(out, ["review", check], false) == true
}

# AIS-LLM-04: model output is untrusted; encode/validate before an interpreter sees it
findings contains lib.finding("AIS-LLM-04", "6.10.4", "deny", sprintf("Model output is consumed by %v without output validation/encoding (XSS / injection risk)", [sort(risky_consumers)])) if {
	lib.is_generative
	count(risky_consumers) > 0
	not detailed_output_review
	not object.get(out, "validation_and_encoding", false) == true
}

# AIS-LLM-05: hardened system prompt (meta-prompt) that resists harmful instructions
findings contains lib.finding("AIS-LLM-05", "6.9.4", "warn", "System prompt has not been hardened against injection") if {
	lib.is_generative
	not object.get(pi, "hardened_system_prompt", false) == true
}

# AIS-LLM-06: adversarial prompt-injection test suite runs before release
findings contains lib.finding("AIS-LLM-06", "5.7, 6.9.4", "warn_high", "No adversarial prompt-injection testing before release") if {
	lib.is_generative
	not object.get(pi, "adversarial_testing", false) == true
}
