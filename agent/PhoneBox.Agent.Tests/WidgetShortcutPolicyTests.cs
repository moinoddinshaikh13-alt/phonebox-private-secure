using PhoneBox.Agent;
using Xunit;

public sealed class WidgetShortcutPolicyTests
{
    private static AgentConfig Load(string pageJson, string shortcuts = "\"shortcuts\":[{\"id\":\"safe\",\"label\":\"Safe\",\"cmd\":\"notepad.exe\"}]")
    {
        var path = Path.Combine(Path.GetTempPath(), $"phonebox-widget-shortcut-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, $"{{{shortcuts},\"pages\":[{pageJson}]}}");
        try { return new ConfigStore(path).Get(); }
        finally { File.Delete(path); File.Delete(path + ".bak"); }
    }

    [Fact]
    public void TopLevelHtmlMustExplicitlyAllowTheShortcut()
    {
        var config = Load("""
            {"id":"p","enabled":true,"widgets":[
                {"id":"html1","type":"html","options":{"allowedShortcuts":["safe"]}},
                {"id":"html2","type":"html","options":{"allowedShortcuts":[]}}]}
            """);
        Assert.True(WidgetShortcutPolicy.Allows(config, "p", "html1", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "html2", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "html1", "other"));
    }

    [Fact]
    public void MissingPageWidgetOrPermissionIsDenied()
    {
        var config = Load("""{"id":"p","enabled":true,"widgets":[{"id":"html1","type":"html"}]}""");
        Assert.False(WidgetShortcutPolicy.Allows(config, "missing", "html1", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "forged", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "html1", "safe"));
    }

    [Fact]
    public void DisabledPageAndDisabledStackChildAreDenied()
    {
        var config = Load("""
            {"id":"p","enabled":false,"widgets":[
                {"id":"html1","type":"html","options":{"allowedShortcuts":["safe"]}},
                {"id":"stack1","type":"stack","options":{"widgets":[
                    {"id":"child1","type":"html","enabled":false,"options":{"allowedShortcuts":["safe"]}}
                ]}}]},
            {"id":"q","enabled":true,"widgets":[]}
            """);
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "html1", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "stack1:child1", "safe"));
    }

    [Fact]
    public void SmartStackChildUsesItsOwnAllowList()
    {
        var config = Load("""
            {"id":"p","enabled":true,"widgets":[
                {"id":"stack1","type":"stack","options":{"widgets":[
                    {"id":"child1","type":"html","enabled":true,"options":{"allowedShortcuts":["safe"]}},
                    {"id":"child2","type":"html","enabled":true,"options":{"allowedShortcuts":[]}}
                ]}}]}
            """);
        Assert.True(WidgetShortcutPolicy.Allows(config, "p", "stack1:child1", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "stack1:child2", "safe"));
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "stack1", "safe"));
    }

    [Fact]
    public void PermissionCannotNameAnUnconfiguredShortcut()
    {
        var config = Load("""
            {"id":"p","enabled":true,"widgets":[
                {"id":"html1","type":"html","options":{"allowedShortcuts":["ghost"]}}]}
            """);
        Assert.False(WidgetShortcutPolicy.Allows(config, "p", "html1", "ghost"));
    }

    [Fact]
    public void NarrowWidgetShortcutRouteUsesThePairedPhoneAndBrowserPanelBoundaries()
    {
        const string path = "/api/widget/p/html1/run/safe";
        Assert.True(Lan.AllowedOverLan(path)); // the paired phone may use it over Wi-Fi
        Assert.True(BrowserPanel.AllowedForBrowser(path)); // the separately paired browser panel keeps its normal shortcut capability
    }
}
