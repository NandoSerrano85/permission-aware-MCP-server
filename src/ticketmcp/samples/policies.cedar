// Example Cedar policies of your own, for TICKET_MCP_POLICY_ENGINE=cedar or cedar-log-only
// with TICKET_MCP_CEDAR_POLICIES pointing at this file. They are added to the scope file,
// which ticket-mcp compiles to Cedar each time it starts (`ticket-mcp policy compile`
// prints it). Check them with `ticket-mcp policy check --cedar <this file>`.
//
// What a policy can read (`ticket-mcp policy schema` prints the whole schema):
//   principal   User::"<name in the scope file>"
//   action      a tool, such as Action::"update_ticket", on Server::"ticket-mcp";
//               Action::"read_ticket" or Action::"change_ticket" on the ticket
//   resource    the ticket as it is now: number, assignment_group, state, priority
//   context     for change_ticket: adds_work_note (true or false) and, when the change
//               sets a state, to_state
//
// A forbid always beats a permit, so a forbid can only narrow what the scope file allows.

// A ticket nobody has started on cannot be put on hold.
@id("no hold before work starts")
forbid (principal, action == Action::"change_ticket", resource)
when {
  resource.state == "New" &&
  context has to_state &&
  context.to_state == "On Hold"
};

// A critical ticket takes work notes, but its state is left to people.
@id("critical tickets keep their state")
forbid (principal, action == Action::"change_ticket", resource)
when { resource.priority == "1 - Critical" && context has to_state };
