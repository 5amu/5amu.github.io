// Exposes the site's search and skill catalogue as WebMCP tools, for AI agents
// running in the visitor's browser. Does nothing where WebMCP isn't supported.
(function () {
  "use strict";

  var manager = window.toolManager;
  var legacy = document.modelContext;
  if (!manager && !legacy) return;

  function getJson(path) {
    return fetch(path).then(function (response) {
      if (!response.ok) throw new Error(path + " answered " + response.status);
      return response.json();
    });
  }

  function absolute(path) {
    return new URL(path, location.origin).href;
  }

  function lower(value) {
    return String(value || "").toLowerCase();
  }

  function list(name, properties) {
    var items = { type: "object", properties: properties, required: Object.keys(properties) };
    var schema = { type: "object", properties: {}, required: [name] };
    schema.properties[name] = { type: "array", items: items };
    return schema;
  }

  var string = { type: "string" };

  var tools = [
    {
      name: "search-posts",
      title: "Search blog posts",
      description:
        "Search the posts of Valerio Casalino's blog (offensive security, vulnerability management, HTB writeups, AI). " +
        "Every word of the query must appear in the title, tags, summary or body. Leave both inputs out to list all posts, newest first.",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string", description: "Words to look for, e.g. \"active directory\"." },
          tag: { type: "string", description: "Only posts with this tag, e.g. \"research\"." }
        }
      },
      outputSchema: list("posts", { title: string, url: string, summary: string, tags: { type: "array", items: string } }),
      execute: function (input) {
        var terms = lower(input && input.query).split(/\s+/).filter(Boolean);
        var tag = lower(input && input.tag).replace(/^#/, "").trim();
        return getJson("/search.json").then(function (posts) {
          var found = posts.filter(function (post) {
            var tags = post.categories || [];
            var text = lower([post.title, tags.join(" "), post.description, post.content].join(" "));
            return (!tag || tags.map(lower).indexOf(tag) !== -1) &&
              terms.every(function (term) { return text.indexOf(term) !== -1; });
          });
          return {
            posts: found.map(function (post) {
              return {
                title: post.title,
                url: absolute(post.url),
                summary: post.description || "",
                tags: post.categories || []
              };
            })
          };
        });
      }
    },
    {
      name: "list-skills",
      title: "List agent skills",
      description:
        "List the agent skills published on this site: what each one does, the command that installs it, and the URL of its SKILL.md.",
      inputSchema: { type: "object", properties: {} },
      outputSchema: list("skills", { name: string, description: string, install: string, url: string }),
      execute: function () {
        return getJson("/.well-known/agent-skills/index.json").then(function (index) {
          return {
            skills: index.skills.map(function (skill) {
              return {
                name: skill.name,
                description: skill.description,
                install: "npx skills add " + absolute("/skills/" + skill.name),
                url: absolute(skill.url)
              };
            })
          };
        });
      }
    }
  ];

  tools.forEach(function (tool) {
    var registered;
    try {
      registered = manager
        ? manager.registerTool({
            name: tool.name,
            naturalLanguageProperties: {
              title: tool.title,
              description: tool.description,
              inputSchema: tool.inputSchema,
              outputSchema: tool.outputSchema,
              annotations: { effectHint: "none" }
            },
            execute: tool.execute
          })
        : legacy.registerTool({
            name: tool.name,
            title: tool.title,
            description: tool.description,
            inputSchema: tool.inputSchema,
            outputSchema: tool.outputSchema,
            annotations: { readOnlyHint: true },
            execute: tool.execute
          });
    } catch (error) {
      registered = Promise.reject(error);
    }
    Promise.resolve(registered).catch(function (error) {
      console.warn("WebMCP: could not register " + tool.name, error);
    });
  });
})();
