<script lang="ts">
  export let name: string;
  export let size = 18;
  const paths: Record<string, string> = {
    servers: 'M4 4h16v6H4z M4 14h16v6H4z M7 7h.01 M7 17h.01 M11 7h6 M11 17h6',
    subscriptions: 'M8 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2h-3 M8 2h8v4H8z M7 11h10 M7 16h7',
    rules: 'M4 6h16 M4 12h16 M4 18h16 M8 3v6 M16 9v6 M10 15v6',
    settings: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1z',
    logs: 'M5 3h14v18H5z M8 7h8 M8 11h8 M8 15h5',
    power: 'M12 2v10 M6 5a9 9 0 1 0 12 0',
    plus: 'M12 5v14 M5 12h14', refresh: 'M20 7v5h-5 M4 17v-5h5 M6 6a8 8 0 0 1 13 3 M18 18a8 8 0 0 1-13-3',
    check: 'M5 12l4 4L19 6', close: 'M6 6l12 12 M6 18L18 6',
    up: 'M6 15l6-6 6 6', down: 'M6 9l6 6 6-6',
    test: 'M3 12h4l3-8 4 16 3-8h4', speed: 'M4 18a9 9 0 1 1 16 0 M12 14l5-6',
    edit: 'M15 4l5 5 M4 20l5-1L21 7l-5-5L4 14z',
    trash: 'M3 6h18 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7 M14 10v7',
  };
</script>
<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={paths[name] || paths.servers}/></svg>
