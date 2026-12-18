using System.Text.Json;

namespace PhoneBox.Agent;

/// <summary>
/// Server-side allow-list for a Custom HTML widget to invoke a configured shortcut. A widget can only invoke
/// shortcuts explicitly named in its own <c>allowedShortcuts</c> option; a sibling widget or a forged widget id
/// cannot borrow that permission. Smart Stack children are checked by their own id and options.
/// </summary>
internal static class WidgetShortcutPolicy
{
    public static bool Allows(AgentConfig config, string pageId, string widgetId, string shortcutId)
    {
        if (string.IsNullOrWhiteSpace(pageId) || string.IsNullOrWhiteSpace(widgetId) || string.IsNullOrWhiteSpace(shortcutId))
            return false;

        var page = config.Pages.FirstOrDefault(p => p.Enabled && p.Id == pageId);
        if (page is null) return false;

        foreach (var widget in page.Widgets ?? [])
        {
            if (widget.Id == widgetId && widget.Type == "html" && Allows(widget.Options, shortcutId))
                return config.Shortcuts.Any(s => s.Id == shortcutId);

            if (widget.Type != "stack") continue;
            var child = StackWidgets.Children(widget).FirstOrDefault(c => c.Enabled && c.Id == widgetId && c.Type == "html");
            if (child is not null && Allows(child.Options, shortcutId))
                return config.Shortcuts.Any(s => s.Id == shortcutId);
        }

        return false;
    }

    private static bool Allows(Dictionary<string, JsonElement>? options, string shortcutId)
    {
        if (options is null || !options.TryGetValue("allowedShortcuts", out var raw) || raw.ValueKind != JsonValueKind.Array)
            return false;

        return raw.EnumerateArray().Any(value =>
            value.ValueKind == JsonValueKind.String
            && string.Equals(value.GetString(), shortcutId, StringComparison.Ordinal));
    }
}
