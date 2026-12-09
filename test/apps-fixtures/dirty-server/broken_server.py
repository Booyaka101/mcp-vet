from mcp.server.mcpserver import MCPServer

mcp = MCPServer("broken-app")

TOOL_META = {
    "_meta": {
        "ui": {
            "resourceUri": "/relative/app.html",
            "csp": {"frameDomains": ["https://*"]},
            "domain": "widget.example.com/app",
        }
    }
}


@mcp.resource("ui://app/view.html", mime_type="text/html")
def view():
    return "<p>hello</p>"
