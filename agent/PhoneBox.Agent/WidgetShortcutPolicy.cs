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

        var separator = widgetId.IndexOf(':');
        var stackId = separator > 0 ? widgetId[..separator] : null;
        var childId = separator > 0 && separator < widgetId.Length - 1 ? widgetId[(separator + 1)..] : null;

        foreach (var widget in page.Widgets ?? [])
        {
            if (widget.Id == widgetId && widget.Type == "html" && Allows(widget.Options, shortcutId))
                return config.Shortcuts.Any(s => s.Id == shortcutId);

            // Stack renders a child with the composite id "{stack widget id}:{child id}" (see widgets/stack.js).
            // Match that exact parent/child pair rather than trusting a child id from another stack.
            if (widget.Type != "stack" || widget.Id != stackId || childId is null) continue;
            var child = StackWidgets.Children(widget).FirstOrDefault(c => c.Enabled && c.Id == childId && c.Type == "html");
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
