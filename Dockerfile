# The container image: the released Linux program, certificate authorities, time zones and a
# user that is not root. It has no shell and no package manager. It is built from what
# `make release` leaves in build/image, so the program is the one in the archives.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# The MCP Registry reads this, to check that the image belongs to the entry in server.json.
LABEL io.modelcontextprotocol.server.name="io.github.NandoSerrano85/ticketmcp"
LABEL org.opencontainers.image.source="https://github.com/NandoSerrano85/permission-aware-MCP-server"
LABEL org.opencontainers.image.licenses="MIT"

ARG TARGETARCH
COPY ${TARGETARCH}/ticket-mcp /ticket-mcp
COPY LICENSE THIRD_PARTY_LICENSES /licenses/

# The state file holds the audit log. A new volume mounted here belongs to the image's user.
COPY --chown=65532:65532 state/ /state/
ENV TICKET_MCP_STATE=/state/ticketmcp.sqlite
VOLUME /state

# Everybody in a container has one account, so here an operator has to give a name.
ENV TICKET_MCP_IN_IMAGE=1

USER 65532:65532
ENTRYPOINT ["/ticket-mcp"]
CMD ["serve"]
