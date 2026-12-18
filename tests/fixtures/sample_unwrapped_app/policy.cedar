@id("org:sample-safe-reads")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:sample-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
  !context.session.taints.contains("untrusted_input")
};
