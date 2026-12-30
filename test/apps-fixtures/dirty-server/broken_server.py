from mcp.server.mcpserver import MCPServer

mcp = MCPServer("broken-app")

TOOL_META = {
    "_meta": {
        "ui/resourceUri": "ui://app/legacy.html",
        "ui": {
            "resourceUri": "/relative/app.html",
            "csp": {"frameDomains": ["https://*"]},
            "domain": "widget.example.com/app",
            "visibility": ["agent"],
            "entrypoints": [{"type": "sidebar"}],
        }
    }
}

RESOURCE_META = {
    "_meta": {
        "ui": {
            "availableDisplayModes": ["inline"],
            "preferredDisplayMode": "pip",
            "permissions": {"camera": True},
        }
    }
}


@mcp.resource("ui://app/view.html", mime_type="text/html")
def view():
    return "<p>hello</p>"
