import { render } from "./service";

export function View(props) {
  return render(props.value);
}
