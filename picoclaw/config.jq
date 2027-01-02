{
  version: 3,
  session: {
    dimensions: ["chat"]
  },
  agents: {
    defaults: {
      workspace: "/var/lib/picoclaw/workspace",
      restrict_to_workspace: true,
      allow_read_outside_workspace: false,
      model_name: "default",
      max_tokens: 8192,
      context_window: 131072,
      temperature: 0.7,
      max_tool_iterations: 20,
      summarize_message_threshold: 20,
      summarize_token_percent: 75,
      max_llm_retries: 2,
      llm_retry_backoff_secs: 2,
      tool_feedback: {
        enabled: false,
        max_args_length: 300,
        separate_messages: false
      }
    }
  },
  model_list: [
    {
      model_name: "default",
      provider: $provider,
      model: $model,
      api_base: $api_base,
      tool_schema_transform: (if $tool_schema_transform != "" then $tool_schema_transform elif $provider == "gemini" then "simple" else "" end),
      api_keys: ["file://model_api.key"]
    }
  ],
  channel_list: {
    telegram: {
      enabled: true,
      type: "telegram",
      allow_from: [$owner],
      settings: {
        token: "file://telegram_bot.token",
        streaming: {
          enabled: true
        }
      }
    }
  },
  tools: {
    filter_sensitive_data: true,
    exec: {
      enabled: false
    },
    spawn: {
      enabled: false
    },
    spawn_status: {
      enabled: false
    },
    subagent: {
      enabled: false
    },
    cron: {
      enabled: false
    },
    mcp: {
      enabled: true,
      discovery: {
        enabled: false
      },
      servers: {
        pico: {
          enabled: true,
          type: "stdio",
          command: "/usr/local/bin/pico-personal",
          args: ["mcp"],
          deferred: false
        }
      }
    }
  },
  hooks: {
    enabled: true,
    defaults: {
      observer_timeout_ms: 500,
      interceptor_timeout_ms: 110000,
      approval_timeout_ms: 110000
    },
    processes: {
      "pico-personal": {
        enabled: true,
        transport: "stdio",
        command: ["/usr/local/bin/pico-personal", "hook", "--managed-tools", "mcp"],
        observe: [
          "agent.tool.exec_start",
          "agent.tool.exec_end",
          "agent.tool.exec_skipped"
        ],
        intercept: ["before_tool", "approve_tool", "after_tool"]
      }
    }
  },
  gateway: {
    host: "127.0.0.1",
    port: 18790,
    hot_reload: false,
    log_level: "info"
  }
}
