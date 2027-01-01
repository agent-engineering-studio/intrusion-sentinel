using System.Net;
using System.Text.Json;
using IntrusionSentinel.Server.Alerts;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Alerts;

public sealed class TeamsAlertTests
{
    private const string FakeToken = "123456789:AAFakeTokenForTestsOnly_abcdefghijklmnop";  // gate:allow-secret: invented for the test
    private const string Workflow = "https://prod-00.westeurope.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=FakeSignatureForTestsOnly";

    private static AlertOptions Teams(string? url = Workflow) => new() { Teams = new TeamsOptions { WorkflowUrl = url } };

    private static AlertOptions Both() => new()
    {
        Telegram = new TelegramOptions { BotToken = FakeToken, ChatId = "424242" },
        Teams = new TeamsOptions { WorkflowUrl = Workflow },
    };

    [Fact]
    public async Task The_sender_posts_one_card_to_the_workflow_and_nothing_else()
    {
        var handler = new FakeHandler { Status = HttpStatusCode.Accepted };
        var sender = new TeamsAlertSender(TeamsAlertSender.NewClient(handler), Teams());

        var result = await sender.SendAsync("PERICOLO · web-01\nhost: evil[.]example", CancellationToken.None);

        Assert.True(result.Ok);
        Assert.Equal(Workflow, Assert.Single(handler.Uris));
        using var doc = JsonDocument.Parse(handler.Body);
        var body = doc.RootElement.GetProperty("attachments")[0].GetProperty("content").GetProperty("body");
        Assert.Equal("PERICOLO · web-01", body[0].GetProperty("inlines")[0].GetProperty("text").GetString());
        Assert.Equal("host: evil[.]example", body[1].GetProperty("inlines")[0].GetProperty("text").GetString());
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "HTTP 401")]
    [InlineData(HttpStatusCode.NotFound, "HTTP 404")]
    [InlineData(HttpStatusCode.Redirect, "HTTP 302")]
    [InlineData(HttpStatusCode.TooManyRequests, "HTTP 429")]
    [InlineData(HttpStatusCode.InternalServerError, "HTTP 500")]
    public async Task A_refusal_says_the_status_and_never_the_address(HttpStatusCode status, string expected)
    {
        // The workflow's error page repeats its own address: it must not come back in the error.
        var handler = new FakeHandler { Status = status, Answer = $"{{\"error\":\"{Workflow}\"}}" };
        var sender = new TeamsAlertSender(TeamsAlertSender.NewClient(handler), Teams());

        var result = await sender.SendAsync("x", CancellationToken.None);

        Assert.False(result.Ok);
        Assert.StartsWith(expected, result.Error);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", result.Error);
        Assert.DoesNotContain("logic.azure.com", result.Error);
    }

    [Fact]
    public async Task An_exception_is_scrubbed_of_the_address()
    {
        var handler = new FakeHandler { Throw = new HttpRequestException($"connection to prod-00.westeurope.logic.azure.com failed for {Workflow}") };
        var sender = new TeamsAlertSender(TeamsAlertSender.NewClient(handler), Teams());

        var result = await sender.SendAsync("x", CancellationToken.None);

        Assert.False(result.Ok);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", result.Error);
        Assert.DoesNotContain("0123456789abcdef", result.Error);
        Assert.DoesNotContain("logic.azure.com", result.Error);
    }

    [Theory]
    [InlineData("https://evil.example/hook?sig=FakeSignatureForTestsOnly")]
    [InlineData("http://prod-00.westeurope.logic.azure.com/workflows/a?sig=FakeSignatureForTestsOnly")]
    public async Task An_address_that_is_not_a_Teams_workflow_is_never_called(string address)
    {
        var handler = new FakeHandler();
        var options = Teams(address);
        var sender = new TeamsAlertSender(TeamsAlertSender.NewClient(handler), options);

        var result = await sender.SendAsync("x", CancellationToken.None);

        Assert.False(result.Ok);
        Assert.Empty(handler.Uris);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", result.Error);
        Assert.False(options.TeamsOn);
        Assert.False(options.Enabled);
    }

    [Fact]
    public void The_options_say_which_channels_are_on_without_a_secret()
    {
        Assert.Equal("on (teams)", Teams().Describe());
        Assert.Equal("on (telegram, teams)", Both().Describe());
        Assert.StartsWith("OFF", new AlertOptions().Describe());
        Assert.Contains("nobody will be warned", new AlertOptions().Describe());
        Assert.Equal(["telegram", "teams"], Both().Channels);
    }

    [Fact]
    public void Scrub_removes_the_secrets_of_both_channels()
    {
        var text = Both().Scrub($"bot{FakeToken} and {Workflow}");

        Assert.DoesNotContain(FakeToken[10..], text);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", text);
    }

    [Fact]
    public async Task With_two_channels_an_alert_goes_to_both()
    {
        var a = new FakeSender();
        var b = new FakeSender();
        var channels = new AlertChannels([("telegram", a), ("teams", b)]);

        var result = await channels.SendAsync("alert", CancellationToken.None);

        Assert.True(result.Ok);
        Assert.Null(result.Error);
        Assert.Equal(["alert"], a.Texts);
        Assert.Equal(["alert"], b.Texts);
    }

    [Fact]
    public async Task One_channel_that_refuses_does_not_stop_the_other_and_is_reported()
    {
        var a = new FakeSender { Fail = "HTTP 404" };
        var b = new FakeSender();
        var refused = new List<string>();
        var channels = new AlertChannels([("teams", a), ("telegram", b)], (name, error) => refused.Add($"{name}: {error}"));

        var result = await channels.SendAsync("alert", CancellationToken.None);

        // Sent: trying it again would repeat it in the channel that took it.
        Assert.True(result.Ok);
        Assert.Equal("alert", b.Texts[0]);
        Assert.Equal(["teams: HTTP 404"], refused);
        Assert.Equal("teams: HTTP 404", result.Error);
    }

    [Fact]
    public async Task A_channel_that_starts_to_refuse_is_told_once_through_the_one_that_works_until_it_takes_a_message_again()
    {
        var teams = new FakeSender { Fail = $"HTTP 404 at {Workflow}" };
        var telegram = new FakeSender();
        var refused = new List<string>();
        var channels = new AlertChannels([("teams", teams), ("telegram", telegram)], (name, _) => refused.Add(name));

        await channels.SendAsync("one", CancellationToken.None);
        await channels.SendAsync("two", CancellationToken.None);
        await channels.SendAsync("three", CancellationToken.None);

        // One notice and one log line for the whole streak, not one for each alert.
        Assert.Equal(["teams"], refused);
        Assert.Equal(["one", AlertChannels.Notice(["teams"]), "two", "three"], telegram.Texts);
        // The notice is a fixed text: nothing of the error, which holds the secret address here.
        Assert.DoesNotContain("FakeSignatureForTestsOnly", telegram.Texts[1]);
        Assert.Contains("Teams", telegram.Texts[1]);
        Assert.Contains("xrc-alerts test", telegram.Texts[1]);

        // It takes a message again: the streak ends, so a new one is told again.
        teams.Fail = null;
        await channels.SendAsync("four", CancellationToken.None);
        teams.Fail = "HTTP 500";
        await channels.SendAsync("five", CancellationToken.None);

        Assert.Equal(["teams", "teams"], refused);
        Assert.Equal(2, telegram.Texts.Count(t => t == AlertChannels.Notice(["teams"])));
        Assert.Equal(["four"], teams.Texts);
    }

    [Fact]
    public async Task The_notice_never_goes_to_the_channel_that_refuses_and_a_working_channel_that_fails_it_changes_nothing()
    {
        var teams = new FakeSender { Fail = "HTTP 404" };
        var telegram = new FakeSender();
        var channels = new AlertChannels([("teams", teams), ("telegram", telegram)]);

        var result = await channels.SendAsync("one", CancellationToken.None);

        Assert.True(result.Ok);
        Assert.Empty(teams.Texts);
        Assert.Equal(2, telegram.Texts.Count);
    }

    [Fact]
    public async Task One_channel_that_throws_does_not_stop_the_other_and_shows_only_the_kind_of_error()
    {
        var b = new FakeSender();
        var channels = new AlertChannels([("teams", new ThrowingSender(Workflow)), ("telegram", b)]);

        var result = await channels.SendAsync("alert", CancellationToken.None);

        Assert.True(result.Ok);
        Assert.Equal("alert", b.Texts[0]);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", result.Error);
        Assert.DoesNotContain(b.Texts, t => t.Contains("FakeSignatureForTestsOnly", StringComparison.Ordinal));
    }

    [Fact]
    public async Task When_every_channel_refuses_the_alert_is_not_sent_and_nothing_is_reported_as_taken()
    {
        var refused = new List<string>();
        var channels = new AlertChannels([("teams", new FakeSender { Fail = "HTTP 500" }), ("telegram", new FakeSender { Fail = "HTTP 401" })],
            (name, error) => refused.Add(name));

        var result = await channels.SendAsync("alert", CancellationToken.None);

        Assert.False(result.Ok);
        Assert.Equal("teams: HTTP 500; telegram: HTTP 401", result.Error);
        Assert.Empty(refused);
    }

    [Fact]
    public async Task With_no_channel_nothing_is_sent()
    {
        var result = await new AlertChannels([]).SendAsync("alert", CancellationToken.None);

        Assert.False(result.Ok);
    }

    [Fact]
    public void Only_the_channels_that_are_on_are_built()
    {
        Assert.Equal(["teams"], AlertChannels.From(Teams(), () => new FakeHandler()).Names);
        Assert.Equal(["telegram", "teams"], AlertChannels.From(Both(), () => new FakeHandler()).Names);
        Assert.Empty(AlertChannels.From(new AlertOptions(), () => new FakeHandler()).Names);
    }

    [Fact]
    public void The_test_message_says_the_outcome_of_each_channel_and_never_a_secret()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-teams-");
        try
        {
            var env = Path.Combine(dir.FullName, "alerts.env");
            File.WriteAllLines(env,
            [
                $"Alerts__Telegram__BotToken={FakeToken}", "Alerts__Telegram__ChatId=424242",
                $"Alerts__Teams__WorkflowUrl={Workflow}", "Alerts__Language=it",
            ]);
            var output = new StringWriter();
            AlertOptions? used = null;

            var code = AlertsCommand.Run(["test", "--env-file", env], output, o =>
            {
                used = o;
                return new AlertChannels([("telegram", new FakeSender()), ("teams", new FakeSender { Fail = $"HTTP 404 at {Workflow}" })]);
            });

            Assert.Equal(1, code);   // one channel did not take it: the command must not say that all is well
            Assert.Equal(Workflow, used!.Teams.WorkflowUrl);
            var text = output.ToString();
            Assert.Contains("controlla Telegram", text);
            Assert.Contains("NON inviato a Teams", text);
            Assert.DoesNotContain("FakeSignatureForTestsOnly", text);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_command_checks_a_workflow_address_read_from_the_input()
    {
        var output = new StringWriter();

        Assert.Equal(0, AlertsCommand.CheckTeams(new StringReader(Workflow + "\n"), output));
        Assert.Equal(1, AlertsCommand.CheckTeams(new StringReader("https://evil.example/hook?sig=FakeSignatureForTestsOnly\n"), output));

        Assert.DoesNotContain("FakeSignatureForTestsOnly", output.ToString());
        Assert.NotEmpty(output.ToString());
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        public List<string> Uris { get; } = [];
        public string Body { get; private set; } = "";
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public string Answer { get; set; } = "";
        public Exception? Throw { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Throw is not null) throw Throw;
            Uris.Add(request.RequestUri!.OriginalString);
            Body = await request.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(Status) { Content = new StringContent(Answer) };
        }
    }

    private sealed class FakeSender : IAlertSender
    {
        public List<string> Texts { get; } = [];
        public string? Fail { get; set; }

        public Task<AlertSendResult> SendAsync(string text, CancellationToken ct)
        {
            if (Fail is not null) return Task.FromResult(new AlertSendResult(false, Fail));
            Texts.Add(text);
            return Task.FromResult(new AlertSendResult(true));
        }
    }

    private sealed class ThrowingSender(string secret) : IAlertSender
    {
        public Task<AlertSendResult> SendAsync(string text, CancellationToken ct) => throw new InvalidOperationException("failed for " + secret);
    }
}
