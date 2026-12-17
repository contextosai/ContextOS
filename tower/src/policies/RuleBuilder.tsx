import { useState } from "react";
import { Icon } from "../components/Icon";
import { condition, decode, encode, needsValue, operators, type Condition, type Fact, type Group } from "./conditions";

type Props = { facts: Fact[]; rule: string; change: (source: string) => void };

export function RuleBuilder({ facts, rule, change }: Props) {
  const [group, setGroup] = useState(() => decode(rule, facts));
  if (!group) {
    const visual = decode(rule, facts);
    return (
      <div className="stack tight">
        <label className="field">
          JsonLogic rule · true flags a violation
          <textarea className="rule-source" spellCheck={false} value={rule} onChange={(e) => change(e.target.value)} />
        </label>
        {visual ? (
          <div>
            <button className="small" onClick={() => setGroup(visual)}>
              Edit conditions
            </button>
          </div>
        ) : (
          <p className="muted small">
            Use the source editor for nested groups or advanced expressions. Simple conditions can also be edited visually.
          </p>
        )}
      </div>
    );
  }

  function update(next: Group) {
    setGroup(next);
    change(encode(next));
  }
  function replace(index: number, next: Condition) {
    update({ ...group!, rows: group!.rows.map((c, i) => (i === index ? next : c)) });
  }
  const empty = !rule;
  return (
    <div className="rule-builder stack" role="group" aria-label="Violation conditions">
      <div className="row wrap">
        <strong>Flag agents when</strong>
        <select
          aria-label="Match conditions"
          value={group.join}
          onChange={(e) => update({ ...group, join: e.target.value === "or" ? "or" : "and" })}
        >
          <option value="and">All conditions match</option>
          <option value="or">Any condition matches</option>
        </select>
      </div>
      <div className="stack tight">
        {group.rows.map((c, i) => {
          const key = i + 1;
          const hasValue = needsValue(c.op);
          return (
            <div key={i} className="condition-row">
              <select
                aria-label={`Condition ${key} field`}
                value={c.fact.key}
                onChange={(e) => replace(i, condition(facts.find((f) => f.key === e.target.value)!))}
              >
                {facts.map((f) => (
                  <option key={f.key} value={f.key}>
                    {f.label}
                  </option>
                ))}
              </select>
              <select
                aria-label={`Condition ${key} comparison`}
                value={c.op}
                onChange={(e) => replace(i, { ...c, op: e.target.value })}
              >
                {Object.entries(operators(c.fact)).map(([op, label]) => (
                  <option key={op} value={op}>
                    {label}
                  </option>
                ))}
              </select>
              {hasValue &&
                (c.fact.kind === "choice" ? (
                  <select
                    aria-label={`Condition ${key} value`}
                    value={c.value}
                    onChange={(e) => replace(i, { ...c, value: e.target.value })}
                  >
                    {c.fact.options.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    aria-label={`Condition ${key} value`}
                    inputMode={c.fact.kind === "number" ? "numeric" : "text"}
                    placeholder={c.fact.kind === "number" ? "Count" : "Enter a value"}
                    value={c.value}
                    onChange={(e) => replace(i, { ...c, value: e.target.value })}
                  />
                ))}
              {group.rows.length > 1 && (
                <button
                  className="small ghost"
                  aria-label={`Remove condition ${key}`}
                  title="Remove condition"
                  onClick={() => update({ ...group, rows: group.rows.filter((_, j) => j !== i) })}
                >
                  <Icon name="close" />
                </button>
              )}
            </div>
          );
        })}
      </div>
      {empty && (
        <p role="alert" className="small">
          Complete each condition. Counts must be whole numbers of zero or more.
        </p>
      )}
      <div className="row wrap">
        <button
          className="small"
          disabled={group.rows.length >= 24}
          onClick={() =>
            update({
              ...group,
              rows: [...group.rows, condition(facts.find((f) => !group.rows.some((c) => c.fact.key === f.key)) ?? facts[0]!)],
            })
          }
        >
          <Icon name="plus" size={14} /> Add condition
        </button>
        <button className="small ghost right" disabled={empty} onClick={() => setGroup(undefined)}>
          Edit JsonLogic
        </button>
      </div>
    </div>
  );
}
