  init() {
    importScripts('misc.js');

    version.init();

    if (version.console !== 4) {
      throw new Error(`Unsupported console ${version.console}`);
    }

    importScripts('impl.js');
    importScripts('userland.js');

    // leaks worker JSC pointers into main thread
    marker_arr.fill(0x41414141); // easier to find in memory
    marker_arr.leak = arw.leak;
    marker_arr.master = arw.master;
    marker_arr.victim = arw.victim;

    transfer.push(marker_arr.buffer);

    return marker_arr;
  },
