package main

import "sync"

// mapFiles applies fn to every index in [0, n) with at most jobs workers.
// Every index is processed exactly once even when earlier ones fail: the
// sequential CLI contract attempts every file and reports every failure, and
// the parallel path must preserve that exactly - a failed or incomplete run
// never silently succeeds, and per-file errors stay reportable in path order.
// fn must be safe for concurrent use and write only its own indexed slot.
func mapFiles(n, jobs int, fn func(i int) error) []error {
	errs := make([]error, n)
	if jobs <= 1 || n <= 1 {
		for i := 0; i < n; i++ {
			errs[i] = fn(i)
		}
		return errs
	}
	if jobs > n {
		jobs = n
	}
	idx := make(chan int, jobs)
	var wg sync.WaitGroup
	wg.Add(jobs)
	for w := 0; w < jobs; w++ {
		go func() {
			defer wg.Done()
			for i := range idx {
				errs[i] = fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		idx <- i
	}
	close(idx)
	wg.Wait()
	return errs
}
