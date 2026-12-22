@id("org:allow-safe-reads-and-internal")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:allow-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
  !context.session.taints.contains("untrusted_input")
};

@id("org:allow-approved-privileged-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.mutation_class == "privileged_mutation" &&
  context.has_valid_approval == true
};

@id("org:allow-handoff")
permit(
  principal,
  action == Kest::Action::"HandoffOut",
  resource
) when {
  context.remaining_depth > 0
};

// Custom org policy example: explicit Cedar `forbid` overrides `permit` above so
// once a session reads sensitive data, outbound web search queries are blocked
// to prevent sensitive deal terms from leaving the org via search queries.
@id("org:forbid-web-search-after-sensitive")
forbid(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.tool_id == "web_search" &&
  context.session.taints.contains("sensitive_data")
};
