using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

public sealed class MachineRoleTests
{
    private const string Subscription = "/subscriptions/00000000-0000-0000-0000-0000000000aa";
    private const string Group = Subscription + "/resourceGroups/rg-example";
    private const string Machine = Group + "/providers/Microsoft.Compute/virtualMachines/vm-example";
    private const string Person = "11111111-2222-3333-4444-555555555555";
    private const string UserLogin = "fb879df8-f326-4884-b1cf-06f3ad86be52";
    private const string Owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";

    private static string Answer(params (string Role, string Scope)[] assignments) =>
        "{\"value\":[" + string.Join(",", assignments.Select(a =>
            "{\"properties\":{\"roleDefinitionId\":\"" + Subscription + "/providers/Microsoft.Authorization/roleDefinitions/" + a.Role +
            "\",\"principalId\":\"" + Person + "\",\"scope\":\"" + a.Scope + "\"}}")) + "]}";

    [Fact]
    public void The_question_is_about_one_person_on_this_machine_and_follows_their_groups()
    {
        var uri = MachineRole.Request(Machine, Person.ToUpperInvariant());

        Assert.Equal("management.azure.com", uri.Host);
        Assert.Equal(Machine + "/providers/Microsoft.Authorization/roleAssignments", uri.AbsolutePath);
        Assert.Contains("$filter=assignedTo('" + Person + "')", Uri.UnescapeDataString(uri.Query));
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("11111111-2222-3333-4444-555555555555') or ('1'='1")]
    public void An_id_that_is_not_one_is_never_put_in_the_question(string person) =>
        Assert.Throws<ArgumentException>(() => MachineRole.Request(Machine, person));

    [Theory]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm")]
    [InlineData(Machine + "/extensions/x")]
    [InlineData(Machine + "?x=1")]
    [InlineData("https://management.example" + Machine)]
    public void Only_the_id_of_a_virtual_machine_is_accepted(string machine)
    {
        Assert.False(MachineRole.IsMachineId(machine));
        Assert.Throws<ArgumentException>(() => MachineRole.Request(machine, Person));
    }

    [Theory]
    [InlineData(Machine)]
    [InlineData(Group)]
    [InlineData(Subscription)]
    [InlineData("/providers/Microsoft.Management/managementGroups/example")]
    public void Who_may_sign_in_to_the_machine_as_administrator_is_an_administrator(string scope) =>
        Assert.True(MachineRole.Read(Answer((MachineRole.AdministratorLogin.ToUpperInvariant(), scope)), Machine).Administrator);

    [Fact]
    public void The_role_of_user_of_the_machine_is_not_enough_and_neither_is_owning_it()
    {
        Assert.False(MachineRole.Read(Answer((UserLogin, Machine), (Owner, Subscription)), Machine).Administrator);
        Assert.False(MachineRole.Read(Answer(), Machine).Administrator);
    }

    [Theory]
    [InlineData(Group + "/providers/Microsoft.Compute/virtualMachines/vm-example-2")]
    [InlineData(Group + "/providers/Microsoft.Compute/virtualMachines/vm-example/extensions/x")]
    [InlineData(Subscription + "/resourceGroups/rg-exam")]
    [InlineData("/subscriptions/00000000-0000-0000-0000-0000000000bb")]
    public void The_role_on_another_machine_or_below_this_one_does_not_count(string scope) =>
        Assert.False(MachineRole.Read(Answer((MachineRole.AdministratorLogin, scope)), Machine).Administrator);

    [Theory]
    [InlineData("")]
    [InlineData("<html>sign in</html>")]
    [InlineData("[]")]
    [InlineData("{\"error\":{\"code\":\"AuthorizationFailed\"}}")]
    [InlineData("{\"value\":\"yes\"}")]
    public void An_answer_that_is_not_the_expected_one_is_an_error_never_a_yes(string json) =>
        Assert.Throws<FormatException>(() => MachineRole.Read(json, Machine));

    [Fact]
    public void Text_where_an_assignment_should_be_is_passed_over()
    {
        var json = "{\"value\":[\"administrator\",{\"properties\":\"" + MachineRole.AdministratorLogin + "\"},{\"properties\":{\"roleDefinitionId\":7}}]}";
        Assert.False(MachineRole.Read(json, Machine).Administrator);
    }

    [Fact]
    public void The_rest_of_a_long_answer_is_asked_only_to_Azure()
    {
        var more = "{\"value\":[],\"nextLink\":\"https://management.azure.com/next?page=2\"}";
        var elsewhere = "{\"value\":[],\"nextLink\":\"https://management.azure.com.attacker.example/next\"}";
        var plain = "{\"value\":[],\"nextLink\":\"http://management.azure.com/next\"}";

        Assert.Equal("/next", MachineRole.Read(more, Machine).Next?.AbsolutePath);
        Assert.Null(MachineRole.Read(elsewhere, Machine).Next);
        Assert.Null(MachineRole.Read(plain, Machine).Next);
    }
}
