using System.Text.Json;
using IntrusionSentinel.Core.Perimeter;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Perimeter;

public sealed class TeamsMessageTests
{
    private const string Workflow = "https://prod-00.westeurope.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=FakeSignatureForTestsOnly";

    private static List<string> Lines(string card)
    {
        using var doc = JsonDocument.Parse(card);
        var content = doc.RootElement.GetProperty("attachments")[0].GetProperty("content");
        return content.GetProperty("body").EnumerateArray()
            .Select(b => b.GetProperty("inlines")[0].GetProperty("text").GetString()!).ToList();
    }

    [Fact]
    public void A_message_becomes_one_adaptive_card_with_a_block_for_each_line()
    {
        var card = TeamsMessage.Card("Sentinel: CRITICO\nhost: evil[.]example\n\n192[.]0[.]2[.]10");

        using var doc = JsonDocument.Parse(card);
        Assert.Equal("message", doc.RootElement.GetProperty("type").GetString());
        var attachment = doc.RootElement.GetProperty("attachments")[0];
        Assert.Equal("application/vnd.microsoft.card.adaptive", attachment.GetProperty("contentType").GetString());
        Assert.Equal("AdaptiveCard", attachment.GetProperty("content").GetProperty("type").GetString());
        Assert.Equal(["Sentinel: CRITICO", "host: evil[.]example", " ", "192[.]0[.]2[.]10"], Lines(card));
    }

    [Fact]
    public void Every_block_is_a_run_of_plain_text_so_nothing_in_a_log_is_formatted()
    {
        // What a log could carry to become a link, a mention or bold text in a text block.
        var hostile = "[click](https://evil.example) <at>everyone</at> **bold** ![x](https://evil.example/a.png)";

        var card = TeamsMessage.Card(hostile);

        using var doc = JsonDocument.Parse(card);
        var content = doc.RootElement.GetProperty("attachments")[0].GetProperty("content");
        foreach (var block in content.GetProperty("body").EnumerateArray())
        {
            Assert.Equal("RichTextBlock", block.GetProperty("type").GetString());
            foreach (var run in block.GetProperty("inlines").EnumerateArray())
            {
                Assert.Equal("TextRun", run.GetProperty("type").GetString());
                Assert.False(run.TryGetProperty("selectAction", out _));
            }
        }
        // The text is carried as it is, not interpreted; and the card has no action and no mention.
        Assert.Equal([hostile], Lines(card));
        Assert.False(content.TryGetProperty("actions", out _));
        Assert.False(content.TryGetProperty("msteams", out _));
    }

    [Fact]
    public void A_long_message_keeps_its_first_lines_and_says_that_it_was_cut()
    {
        var text = string.Join('\n', Enumerable.Range(1, 500).Select(i => $"line {i}"));

        var lines = Lines(TeamsMessage.Card(text));

        Assert.Equal("line 1", lines[0]);
        Assert.True(lines.Count <= TeamsMessage.MaxLines + 1);
        Assert.Equal("…", lines[^1]);
    }

    [Fact]
    public void One_very_long_line_is_cut_too()
    {
        var lines = Lines(TeamsMessage.Card(new string('a', TeamsMessage.MaxCharacters * 2)));

        Assert.True(lines.Sum(l => l.Length) <= TeamsMessage.MaxCharacters + 1);
        Assert.Equal("…", lines[^1]);
    }

    [Fact]
    public void The_cut_never_leaves_half_of_an_emoji()
    {
        // The last character that fits is the first half of a two-part character.
        var text = new string('a', TeamsMessage.MaxCharacters - 1) + "🚨" + "tail";

        var card = TeamsMessage.Card(text);
        var lines = Lines(card);

        Assert.Equal(new string('a', TeamsMessage.MaxCharacters - 1), lines[0]);
        Assert.Equal("…", lines[^1]);
        Assert.DoesNotContain(lines, l => l.Any(char.IsSurrogate));
    }

    [Theory]
    [InlineData(Workflow)]
    [InlineData("https://default0123456789abcdef.01.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=Fake")]
    public void A_workflow_address_of_Microsoft_is_accepted(string address)
    {
        Assert.True(TeamsMessage.IsWorkflowAddress(address, out var reason), reason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("just some words")]
    [InlineData("http://prod-00.westeurope.logic.azure.com/workflows/a?sig=b")]              // not https
    [InlineData("https://evil.example/workflows/a?sig=b")]                                   // not Microsoft's
    [InlineData("https://logic.azure.com.evil.example/workflows/a?sig=b")]                   // a look-alike ending
    [InlineData("https://evillogic.azure.com/workflows/a?sig=b")]                            // no dot before the ending
    [InlineData("https://user:pass@prod-00.westeurope.logic.azure.com/workflows/a?sig=b")]   // credentials in the address
    [InlineData("https://prod-00.westeurope.logic.azure.com:8443/workflows/a?sig=b")]        // another port
    [InlineData("https://192.0.2.10/workflows/a?sig=b")]                                     // an address, not a name
    public void Anything_else_is_refused_with_a_reason_that_does_not_repeat_it(string address)
    {
        Assert.False(TeamsMessage.IsWorkflowAddress(address, out var reason));
        Assert.NotEmpty(reason);
        if (address.Length > 0) Assert.DoesNotContain(address, reason);
    }

    [Fact]
    public void The_address_and_its_signature_are_scrubbed_from_a_text()
    {
        var text = $"POST {Workflow} failed; sig=FakeSignatureForTestsOnly; /workflows/0123456789abcdef/triggers/manual/paths/invoke";

        var scrubbed = TeamsMessage.Scrub(text, Workflow);

        Assert.DoesNotContain("FakeSignatureForTestsOnly", scrubbed);
        Assert.DoesNotContain("0123456789abcdef", scrubbed);
        Assert.DoesNotContain("logic.azure.com", scrubbed);
    }

    [Fact]
    public void Scrubbing_without_an_address_changes_nothing()
    {
        Assert.Equal("HTTP 400", TeamsMessage.Scrub("HTTP 400", null));
    }
}
