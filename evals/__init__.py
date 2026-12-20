"""An eval for the server, adapted from the eval-gate project.

A labelled set of tool-call scenarios is run through a real MCP client against the
server. Code graders mark each case pass or fail, and a gate compares a change with
the base branch case by case. See ``evals/README.md``.
"""
