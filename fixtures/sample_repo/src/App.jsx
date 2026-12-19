// Invented fixture component.
import { rowsFor } from "./plots.js";

export default function App() {
  return <p>{rowsFor(6, 4).length} rows planned</p>;
}
