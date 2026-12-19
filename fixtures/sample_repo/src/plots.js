// Invented fixture source: split a number of beds into rows of a given width.
export function rowsFor(beds, width) {
  const rows = [];
  for (let left = beds; left > 0; left -= width) rows.push(Math.min(width, left));
  return rows;
}
