// Text the playground writes: policies as compact JSON (one constraint per
// line), and where a failed check comes from.

function inline(value: unknown): string {
  // integers past 2^53, as the core reads constraints back
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (Array.isArray(value)) {
    return `[${value.map(inline).join(', ')}]`;
  }
  if (typeof value === 'object' && value !== null) {
    const memberList = Object.entries(value).map(
      ([key, member]) => `${JSON.stringify(key)}: ${inline(member)}`,
    );
    return `{${memberList.join(', ')}}`;
  }
  return JSON.stringify(value);
}

export function formatPolicies(policyList: unknown[]): string {
  const lineList = policyList.map((policy) => {
    if (typeof policy !== 'object' || policy === null || Array.isArray(policy)) {
      return `  ${inline(policy)}`;
    }
    const {constraints, ...rest} = policy as Record<string, unknown>;
    const head = inline(rest);
    if (!Array.isArray(constraints) || constraints.length === 0) {
      return `  ${head}`;
    }
    const constraintText = constraints.map((item) => `    ${inline(item)}`).join(',\n');
    return `  ${head.slice(0, -1)}, "constraints": [\n${constraintText}\n  ]}`;
  });
  return `[\n${lineList.join(',\n')}\n]`;
}

export function formatArguments(value: unknown): string {
  return inline(value);
}

export function describeOrigin(origin: number | 'authorizer'): string {
  if (origin === 'authorizer') {
    return 'the server';
  }
  return origin === 0 ? 'the issuer’s grant' : `narrowing block ${origin}`;
}

export function parseJson(text: string): {value?: unknown; error?: string} {
  try {
    return {value: JSON.parse(text)};
  } catch (error) {
    return {error: error instanceof Error ? error.message : String(error)};
  }
}
