package reference

import clock "github.com/faustbrian/go-clock"

// stampClock is the wall clock for readings this composition persists and
// later compares. PostgreSQL stores microseconds and Linux clocks read
// nanoseconds, so readings are rounded to whole microseconds once here.
// Elapsed time, timers and sleeps keep clock.System, which this does not
// replace, because rounding drops the monotonic reading.
var stampClock = clock.MicrosecondPrecision{Clock: clock.System{}}
