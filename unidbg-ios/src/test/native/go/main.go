// A library with the runtime of Go, for GoTest. ../build_go.sh makes it.
package main

import "C"
import (
	"runtime"
	"sync"
	"time"
)

// started tells of what an initializer does, which runs on a thread of the runtime.
var started = make(chan string)

func init() {
	go func() { started <- runtime.GOOS }()
}

//export go_started
func go_started() *C.char {
	return C.CString(<-started)
}

//export go_routines
func go_routines(count int64) int64 {
	var group sync.WaitGroup
	var mutex sync.Mutex
	sum := int64(0)
	for i := int64(0); i < count; i++ {
		group.Add(1)
		go func(number int64) {
			defer group.Done()
			time.Sleep(time.Millisecond)
			mutex.Lock()
			defer mutex.Unlock()
			sum += number
		}(i)
	}
	group.Wait()
	runtime.GC()
	return sum
}

//export go_panic
func go_panic(pointer *int64) (text *C.char) {
	defer func() { text = C.CString(recover().(error).Error()) }()
	*pointer = 1
	return nil
}

func main() {}
