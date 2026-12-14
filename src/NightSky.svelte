<script lang="ts">
  // Keep the landscape still when the connection state changes.
  let seed = 39;
  function random() {
    seed = seed * 16807 % 2147483647;
    return seed / 2147483647;
  }
  const stars = Array.from({ length: 330 }, () => ({
    x: random() * 1060, y: random() * 220, r: 0.3 + random() ** 4, opacity: 0.25 + random() * 0.7
  }));
  const mountains = ['#57477f', '#30315c', '#191f40', '#0b1021'].map((fill, layer) => {
    let path = 'M0 275';
    let trees = '';
    for (let x = 0; x <= 1060; x += 4) {
      const y = 175 + layer * 19 + 15 * Math.sin(x / 54 + layer) + 12 * Math.cos(x / 27 + layer)
        + random() * 6 - 45 * Math.max(0, (x - 920) / 140);
      path += ` L${x} ${y.toFixed(1)}`;
      if (layer >= 2 && random() > 0.28) {
        const height = Math.round((random() ** 3 * 40 + 7) * (layer - 1) * 0.65);
        trees += ` M${x} ${Math.round(y) - height} l${height / 5} ${height + 4} h-${height * 2 / 5}Z`;
      }
    }
    return { fill, path: path + ' V275Z', trees };
  });
</script>

<svg aria-hidden="true" viewBox="0 0 1060 275" preserveAspectRatio="none">
  <defs>
    <radialGradient id="night" cx=".74" cy=".85" r=".76">
      <stop stop-color="#f8ae99"/><stop offset=".18" stop-color="#9463bc"/>
      <stop offset=".43" stop-color="#3a4285"/><stop offset=".74" stop-color="#152248"/>
      <stop offset="1" stop-color="#090e22"/>
    </radialGradient>
    <linearGradient id="mist" x2="0" y2="1">
      <stop stop-color="#758fff" stop-opacity="0"/><stop offset="1" stop-color="#7fffea" stop-opacity=".48"/>
    </linearGradient>
    <filter id="blur"><feGaussianBlur stdDeviation="7"/></filter>
    <path id="spark" d="M0 -9Q1 -1 6 0Q1 1 0 9Q-1 1 -6 0Q-1 -1 0 -9" fill="#ffebbc"/>
  </defs>
  <rect width="1060" height="275" fill="url(#night)"/>
  <path filter="url(#blur)" fill="url(#mist)" d="M320 0 H1060 V65 C915 38 838 176 674 126 S476 197 320 214Z"/>
  {#each stars as star}<circle cx={star.x} cy={star.y} r={star.r} fill="white" opacity={star.opacity}/>{/each}
  <path d="M514 179L588 104 643 119 738 57 848 92 936 73" fill="none" stroke="#ffe0a6" opacity=".48"/>
  {#each [[514,179],[588,104],[643,119],[738,57],[848,92],[936,73],[490,72],[991,137]] as point}
    <use href="#spark" x={point[0]} y={point[1]}/>
  {/each}
  {#each mountains as mountain}
    <g fill={mountain.fill}><path d={mountain.path}/><path d={mountain.trees}/></g>
  {/each}
</svg>

<style>
  svg { position: absolute; inset: 0; width: 100%; height: 100%; z-index: -2; }
</style>
