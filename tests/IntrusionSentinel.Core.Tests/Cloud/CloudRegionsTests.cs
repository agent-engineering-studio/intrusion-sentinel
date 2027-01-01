using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The regions of the application that a person names for a watch, and the components in each (specs/017).</summary>
public class CloudRegionsTests
{
    private static readonly string[] Names =
    [
        "italynorth", "westeurope", "northeurope", "francecentral", "francesouth", "germanywestcentral",
        "germanynorth", "swedencentral", "switzerlandnorth", "switzerlandwest", "norwayeast",
    ];

    private static CloudRegion Region(string name, params string[] components) => new(name, components);

    [Fact]
    public void A_region_with_its_components_is_read_and_written_back()
    {
        Assert.True(CloudRegions.TryParse("italynorth:web-one,sql-one", out var region, out _));

        Assert.Equal("italynorth", region.Name);
        Assert.Equal(["web-one", "sql-one"], region.Components);
        Assert.Equal("italynorth:web-one,sql-one", region.Text);
    }

    [Fact]
    public void Runs_of_spaces_in_a_component_of_the_setting_or_of_the_log_are_one_space()
    {
        Assert.True(CloudRegions.TryParse("italynorth:Web  Shop,web shop", out var first, out _));
        Assert.True(CloudRegions.TryParse("westeurope:sql   shop", out var second, out _));

        Assert.Equal(["Web Shop"], first.Components);
        Assert.Equal("westeurope:sql shop", second.Text);
        Assert.Equal(["italynorth"], CloudRegions.Of([first, second], ["web   shop"]));
        Assert.Equal(["westeurope"], CloudRegions.Of([first, second], ["SQL  Shop"]));
    }

    [Fact]
    public void A_region_alone_needs_no_component()
    {
        Assert.True(CloudRegions.TryParse("italynorth", out var region, out _));

        Assert.Empty(region.Components);
        Assert.Equal("italynorth", region.Text);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("atlantis")]
    [InlineData("atlantis:web-one")]
    [InlineData("45.46,9.19")]
    [InlineData("italynorth:web\"one")]
    [InlineData("italynorth:web'one")]
    [InlineData("italynorth:web-one,westeurope:sql-one")]
    [InlineData("italynorth:web-one\nsql-one")]
    [InlineData("italynorth:web-one; echo x")]
    [InlineData("italynorth:$(id)")]
    [InlineData("italynorth:<script>")]
    public void An_unknown_region_and_hostile_component_text_are_refused_with_a_reason(string? text)
    {
        Assert.False(CloudRegions.TryParse(text, out _, out var problem));
        Assert.NotEmpty(problem);
    }

    [Fact]
    public void A_region_takes_so_many_components_and_no_more()
    {
        var most = string.Join(",", Enumerable.Range(0, CloudRegions.MaxComponents).Select(i => $"web-{i}"));

        Assert.Equal((10, 50), (CloudRegions.Max, CloudRegions.MaxComponents));
        Assert.True(CloudRegions.TryParse($"italynorth:{most}", out _, out _));
        Assert.False(CloudRegions.TryParse($"italynorth:{most},one-more", out _, out var problem));
        Assert.NotEmpty(problem);
    }

    [Theory]
    [InlineData("web-one")]
    [InlineData("Web App_2.prod")]
    [InlineData("api/orders [blue] (2)")]
    public void A_component_is_made_of_letters_digits_and_a_few_signs(string text) => Assert.True(CloudRegions.IsComponent(text));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("web,sql")]
    [InlineData("web:sql")]
    [InlineData("web\"one")]
    [InlineData("web'one")]
    [InlineData("web\none")]
    [InlineData("<b>web</b>")]
    [InlineData("web;id")]
    [InlineData("web|sql")]
    public void Other_text_is_not_a_component(string? text) => Assert.False(CloudRegions.IsComponent(text));

    [Fact]
    public void A_component_is_at_most_a_hundred_characters()
    {
        Assert.True(CloudRegions.IsComponent(new string('a', 100)));
        Assert.False(CloudRegions.IsComponent(new string('a', 101)));
    }

    [Fact]
    public void No_region_one_region_or_regions_with_their_components_are_a_valid_setting()
    {
        Assert.Null(CloudRegions.Problem([]));
        Assert.Null(CloudRegions.Problem([Region("italynorth")]));
        Assert.Null(CloudRegions.Problem([Region("italynorth", "web-one"), Region("westeurope", "web-two")]));
        Assert.Null(CloudRegions.Problem(Names.Take(CloudRegions.Max).Select((n, i) => Region(n, $"web-{i}")).ToList()));
    }

    [Fact]
    public void More_regions_than_a_watch_takes_are_refused() =>
        Assert.NotNull(CloudRegions.Problem(Names.Take(CloudRegions.Max + 1).Select((n, i) => Region(n, $"web-{i}")).ToList()));

    [Fact]
    public void With_several_regions_each_one_must_name_its_components() =>
        Assert.NotNull(CloudRegions.Problem([Region("italynorth", "web-one"), Region("westeurope")]));

    [Fact]
    public void The_same_region_twice_is_refused() =>
        Assert.NotNull(CloudRegions.Problem([Region("italynorth", "web-one"), Region("ItalyNorth", "web-two")]));

    [Fact]
    public void A_component_is_in_one_region_only_whatever_its_case() =>
        Assert.NotNull(CloudRegions.Problem([Region("italynorth", "web-one"), Region("westeurope", "WEB-ONE")]));

    private static readonly CloudRegion[] Two = [Region("italynorth", "web-one", "sql-one"), Region("westeurope", "web-two")];

    [Fact]
    public void The_regions_of_the_components_come_once_each_in_the_order_of_the_setting()
    {
        Assert.Equal(["westeurope"], CloudRegions.Of(Two, ["WEB-TWO"]));
        Assert.Equal(["italynorth", "westeurope"], CloudRegions.Of(Two, ["web-two", "SQL-One", "web-one"]));
    }

    [Fact]
    public void With_several_regions_a_component_in_no_region_is_not_guessed()
    {
        Assert.Empty(CloudRegions.Of(Two, ["web-three"]));
        Assert.Empty(CloudRegions.Of(Two, []));
        Assert.Equal(["italynorth"], CloudRegions.Of(Two, ["web-three", "web-one"]));
    }

    [Fact]
    public void One_region_takes_everything()
    {
        CloudRegion[] one = [Region("westeurope")];

        Assert.Equal(["westeurope"], CloudRegions.Of(one, []));
        Assert.Equal(["westeurope"], CloudRegions.Of(one, ["web-three"]));
        Assert.Equal(["westeurope"], CloudRegions.Of([Region("westeurope", "web-one")], ["web-three"]));
        Assert.Empty(CloudRegions.Of([], ["web-one"]));
    }

    [Fact]
    public void A_component_called_like_a_region_adds_no_region()
    {
        Assert.Empty(CloudRegions.Of(Two, ["northeurope", "italynorth"]));
        Assert.Equal(["westeurope"], CloudRegions.Of([Region("westeurope")], ["italynorth"]));
    }
}
