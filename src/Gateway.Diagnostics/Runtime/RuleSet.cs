using System.Text.Json;
using System.Text.Json.Serialization;

namespace Gateway.Diagnostics.Runtime;

/// <summary>rules.json 模型：阈值与文案全部外置，代码里不写死任何数字。</summary>
public sealed class RuleSet
{
    public int SchemaVersion { get; set; } = 1;
    public string Version { get; set; } = "unknown";
    public double CpuBaselineOpsPerMs { get; set; }
    public VerdictRule Verdict { get; set; } = new();
    public List<CategoryRule> Categories { get; set; } = [];

    [JsonIgnore]
    private Dictionary<string, CategoryRule>? _byId;

    [JsonIgnore]
    private Dictionary<string, RuleItem>? _items;

    [JsonIgnore]
    public IReadOnlyDictionary<string, CategoryRule> CategoryById =>
        _byId ??= Categories.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);

    [JsonIgnore]
    public IReadOnlyDictionary<string, RuleItem> Items =>
        _items ??= Categories.SelectMany(c => c.Items).ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);

    [JsonIgnore]
    private Dictionary<string, string>? _itemCategory;

    /// <summary>item id → 所属 category id（用于给结论回填分类）。</summary>
    [JsonIgnore]
    public IReadOnlyDictionary<string, string> ItemCategory
    {
        get
        {
            if (_itemCategory is not null) return _itemCategory;
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var category in Categories)
            {
                foreach (var item in category.Items) map[item.Id] = category.Id;
            }

            return _itemCategory = map;
        }
    }

    [JsonIgnore]
    public double TotalWeight => Categories.Sum(c => c.Weight);

    public static RuleSet Load(string path)
    {
        var json = File.ReadAllText(path);
        return Parse(json);
    }

    public static RuleSet Parse(string json)
    {
        var rules = JsonSerializer.Deserialize<RuleSet>(json, JsonOptions)
                    ?? throw new InvalidOperationException("rules.json 解析结果为空");
        if (rules.Categories.Count == 0)
            throw new InvalidOperationException("rules.json 缺少 categories");
        rules._byId = null;
        rules._items = null;
        return rules;
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };
}

public sealed class VerdictRule
{
    public double Recommend { get; set; } = 80;
    public double Caution { get; set; } = 60;
}

public sealed class CategoryRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public int Weight { get; set; }
    public List<RuleItem> Items { get; set; } = [];
}

public sealed class RuleItem
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";

    /// <summary>threshold（数值阈值）/ map（枚举映射）/ info（仅展示不评分）。</summary>
    public string Kind { get; set; } = "threshold";

    /// <summary>higher / lower / absolute。</summary>
    public string Direction { get; set; } = "higher";

    public string? Unit { get; set; }
    public double? Pass { get; set; }
    public double? Warn { get; set; }
    public double? BlockerBelow { get; set; }
    public double? BlockerAbove { get; set; }

    /// <summary>枚举值 → pass/warn/fail/skipped。</summary>
    public Dictionary<string, string>? Map { get; set; }

    /// <summary>命中这些枚举值即阻塞。</summary>
    public List<string>? BlockerKeys { get; set; }

    /// <summary>Fail 即阻塞。</summary>
    public bool Blocker { get; set; }

    public string? Advice { get; set; }
    public string? Fix { get; set; }

    /// <summary>证据兜底（探针没给 evidence 时使用）。</summary>
    public string? PassText { get; set; }
    public string? FailText { get; set; }
}
