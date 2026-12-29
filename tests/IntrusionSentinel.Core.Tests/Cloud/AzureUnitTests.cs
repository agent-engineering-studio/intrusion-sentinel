using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// One azure service reads one workspace. A second workspace is a second instance of the template unit: it must be as
/// closed as the first service, keep its own key, state and port, and be shipped, installed and restarted like it.
/// </summary>
public sealed class AzureUnitTests
{
    private const string InstanceFile = "/etc/intrusion-sentinel/azure.d/%i.env";
    private static readonly string[] Single = File.ReadAllLines(RepoFile("deploy", "linux", "intrusion-sentinel-azure.service"));
    private static readonly string[] Template = File.ReadAllLines(RepoFile("deploy", "linux", "intrusion-sentinel-azure@.service"));
    private static readonly string[] Host = File.ReadAllLines(RepoFile("deploy", "linux", "intrusion-sentinel.service"));
    private static readonly string Install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
    private static readonly string Alerts = File.ReadAllText(RepoFile("deploy", "linux", "xrc-alerts"));
    private static readonly string Package = File.ReadAllText(RepoFile("deploy", "package.sh"));

    [Fact]
    public void An_instance_is_as_closed_as_the_single_service()
    {
        // Every setting of the first service, except those that name its own file, state, port and description, and the
        // line that hides the instances' folder from it.
        var own = new[] { "Description=", "ConditionPathExists=", "EnvironmentFile=/etc/intrusion-sentinel/azure.env", "Environment=Urls=", "StateDirectory=",
            "InaccessiblePaths=-/etc/intrusion-sentinel/azure.d" };
        var shared = Single.Where(l => l.Length > 0 && l[0] != '#' && l[0] != '[' && !own.Any(o => l.StartsWith(o, StringComparison.Ordinal)));

        Assert.All(shared, line => Assert.Contains(line, Template));
        Assert.Contains("NoNewPrivileges=true", Template);
        Assert.Contains("CapabilityBoundingSet=", Template);
        Assert.Contains("InaccessiblePaths=/var/log", Template);
    }

    [Fact]
    public void An_instance_has_its_own_file_and_state()
    {
        Assert.Contains("ConditionPathExists=" + InstanceFile, Template);
        Assert.Contains("EnvironmentFile=" + InstanceFile, Template);
        Assert.Contains("StateDirectory=intrusion-sentinel-azure-%i", Template);
        Assert.Contains("Environment=Server__Mode=azure", Template);
        Assert.DoesNotContain(Template, l => l.Contains("/etc/intrusion-sentinel/azure.env", StringComparison.Ordinal));
    }

    [Fact]
    public void The_host_service_and_the_single_azure_service_cannot_read_the_instances_files()
    {
        // The host service reads logs an attacker writes: the keys and settings of the watch of Azure stay out of its sight.
        Assert.Contains(Host, l => l.StartsWith("InaccessiblePaths=", StringComparison.Ordinal) && l.Split(' ').Contains("-/etc/intrusion-sentinel/azure.d"));
        Assert.Contains("InaccessiblePaths=-/etc/intrusion-sentinel/azure.d", Single);
        Assert.Contains("install -d -m 0750 -g \"$USER_NAME\" \"$ETC_DIR/azure.d\"", Install);
    }

    [Fact]
    public void An_instance_does_not_start_unless_its_file_gives_one_port_on_this_machine_and_no_other_address()
    {
        // No port in the unit: two instances cannot share one. The file must give it, and only on 127.0.0.1.
        Assert.DoesNotContain(Template, l => l.StartsWith("Environment=Urls=", StringComparison.Ordinal));
        var checks = Template.Where(l => l.StartsWith("ExecStartPre=", StringComparison.Ordinal)).ToArray();
        Assert.Equal(2, checks.Length);
        Assert.All(checks, c => Assert.EndsWith(InstanceFile, c));
        Assert.All(checks, c => Assert.True(Array.IndexOf(Template, c) < Array.FindIndex(Template, l => l.StartsWith("ExecStart=", StringComparison.Ordinal))));

        // As systemd reads it: "\\." is a backslash and a dot, "$$" one dollar sign.
        Assert.Contains(@"""^Urls=http://127\\.0\\.0\\.1:[0-9]+$$"" /etc", checks[0]);
        // Exactly one line may give an address or a mode, in any case: a second one, read later, would win.
        Assert.Contains(@"grep -Eic ""^(urls|aspnetcore_urls|dotnet_urls|kestrel__|server__mode)"" ""$$1"")"" = 1'", checks[1]);
    }

    [Fact]
    public void The_package_ships_the_template_and_the_installer_records_it()
    {
        // Each file is one argument of cp: two names without a space between them are one path that does not exist.
        var copied = Package.Split('\n').Single(l => l.StartsWith("cp ", StringComparison.Ordinal)).Split(' ');
        Assert.Contains("\"$HERE/deploy/linux/intrusion-sentinel-azure@.service\"", copied);
        Assert.Contains("\"$HERE/deploy/linux/intrusion-sentinel-azure.service\"", copied);
        Assert.Contains("\"$HERE/deploy/linux/install.sh\"", copied);
        Assert.All(copied.Skip(1), a => Assert.Matches("^\"\\$[A-Z]+/[^\"]*\"$", a));

        Assert.Contains("install -m 0644 \"$HERE/$SERVICE-azure@.service\" \"/etc/systemd/system/$SERVICE-azure@.service\"", Install);
        Assert.Contains("managed_record \"/etc/systemd/system/$SERVICE-azure@.service\"", Install);
    }

    [Fact]
    public void An_upgrade_restarts_every_running_instance_and_says_when_one_is_not_watching()
    {
        var start = Install.IndexOf("azure_restart() {", StringComparison.Ordinal);
        Assert.True(start >= 0, "azure_restart not found");
        var body = Install[start..Install.IndexOf("\n}\n", start, StringComparison.Ordinal)];

        // Only a service a person switched on: the installer never starts the watch of Azure by itself.
        Assert.Contains("systemctl is-active --quiet \"$1\" || return 0", body);
        Assert.Contains("WARNING: $1 does not answer, Azure is not being watched", body);
        Assert.Contains("azure_restart \"$SERVICE-azure\" http://127.0.0.1:8472", Install);
        Assert.Contains("for f in \"$ETC_DIR\"/azure.d/*.env; do", Install);
        Assert.Contains("azure_restart \"$SERVICE-azure@$name\" \"$url\"", Install);
        // A file without its port is not passed over in silence.
        Assert.Contains("systemctl try-restart \"$SERVICE-azure@$name\" || true", Install);
        Assert.Contains("that workspace is not being watched", Install);
    }

    [Fact]
    public void New_alert_settings_reach_the_running_instances()
    {
        Assert.Contains("systemctl try-restart \"$SERVICE-azure@*\"", Alerts);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
