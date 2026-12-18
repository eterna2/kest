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

@id("org:allow-clean-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.mutation_class == "privileged_mutation" &&
  !context.session.taints.contains("untrusted_input")
};

@id("org:allow-approved-restart")
permit(
  principal == Kest::Agent::"secops-triage",
  action == Kest::Action::"ToolCall",
  resource == Kest::Tool::"restart_service"
) when {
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
