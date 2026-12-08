import { helper } from "./util";
import Default, * as ns from "./other";

export interface Runner {
  run(input: string): number;
}

export class Service implements Runner {
  private names = new Map<string, number>();

  constructor(private readonly label: string) {}

  run(input: string): number {
    helper(input);
    return this.lookup(input) ?? ns.fallback(input);
  }

  lookup(key: string): number | undefined {
    return this.names.get(key);
  }
}

export const make = (label: string): Service => new Service(label);

export function entry(): void {
  const svc = make("x");
  svc.run("y");
  Default();
}
