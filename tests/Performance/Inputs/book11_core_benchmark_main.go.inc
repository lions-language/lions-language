
import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sliceChecksum     = 257923704
	mapChecksum       = 294155693
	gcChecksum        = 599423733
	schedulerChecksum = 446496
)

var benchmarkSink int

type resourceSnapshot struct {
	cpuNs       float64
	maxRSSBytes float64
}

func readResourceSnapshot() resourceSnapshot {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return resourceSnapshot{}
	}
	timevalNs := func(value syscall.Timeval) float64 {
		return float64(value.Sec)*1e9 + float64(value.Usec)*1e3
	}
	return resourceSnapshot{
		cpuNs:       timevalNs(usage.Utime) + timevalNs(usage.Stime),
		maxRSSBytes: float64(usage.Maxrss) * 1024,
	}
}

func percentile(values []float64, probability float64) float64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	if len(ordered) == 1 {
		return ordered[0]
	}
	position := float64(len(ordered)-1) * probability
	lower := int(position)
	upper := lower
	if float64(lower) != position {
		upper++
	}
	fraction := position - float64(lower)
	return ordered[lower]*(1-fraction) + ordered[upper]*fraction
}

func maximum(values []float64) float64 {
	result := 0.0
	for _, value := range values {
		if value > result {
			result = value
		}
	}
	return result
}

type gcObservation struct {
	forcedCollectionNs []float64
	providerPauseNs     []float64
	deepNs              float64
	churnNs             float64
	denseNs             float64
	largeNs             float64
	cleanupNs           float64
	peakLiveBytes       uint64
	peakCommittedBytes  uint64
}

func observeGC(observation *gcObservation) {
	if observation == nil {
		runtime.GC()
		return
	}
	started := time.Now()
	runtime.GC()
	observation.forcedCollectionNs = append(
		observation.forcedCollectionNs, float64(time.Since(started).Nanoseconds()))
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	if stats.NumGC != 0 {
		index := (stats.NumGC - 1) % uint32(len(stats.PauseNs))
		observation.providerPauseNs = append(
			observation.providerPauseNs, float64(stats.PauseNs[index]))
	}
	if stats.HeapAlloc > observation.peakLiveBytes {
		observation.peakLiveBytes = stats.HeapAlloc
	}
	if stats.HeapSys > observation.peakCommittedBytes {
		observation.peakCommittedBytes = stats.HeapSys
	}
}

func benchmarkGCWork(observation *gcObservation) int {
	const graphDepth = 256
	const churnRounds = 24
	const churnNodes = 48
	const denseNodes = 96
	const largeElements = 4096

	deepStarted := time.Now()
	graph := BuildGraph(graphDepth)
	observeGC(observation)
	deepChecksum := GraphChecksum(graph)
	if observation != nil {
		observation.deepNs += float64(time.Since(deepStarted).Nanoseconds())
	}
	churnStarted := time.Now()
	churnChecksum := 0
	for index := 0; index < churnRounds; index++ {
		churn := BuildGraph(churnNodes)
		observeGC(observation)
		churnChecksum = (churnChecksum*31 + GraphChecksum(churn)) % 1000000007
		churn = nil
		observeGC(observation)
	}
	if observation != nil {
		observation.churnNs += float64(time.Since(churnStarted).Nanoseconds())
	}
	denseStarted := time.Now()
	dense := BuildDenseGraph(denseNodes)
	observeGC(observation)
	denseChecksum := DenseGraphChecksum(dense)
	if observation != nil {
		observation.denseNs += float64(time.Since(denseStarted).Nanoseconds())
	}
	largeStarted := time.Now()
	largeChecksum := LargeObjectChecksum(largeElements)
	observeGC(observation)
	if observation != nil {
		observation.largeNs += float64(time.Since(largeStarted).Nanoseconds())
	}
	checksum := deepChecksum
	checksum = (checksum*1009 + churnChecksum) % 1000000007
	checksum = (checksum*1009 + denseChecksum) % 1000000007
	checksum = (checksum*1009 + largeChecksum) % 1000000007
	runtime.KeepAlive(graph)
	runtime.KeepAlive(dense)
	graph = nil
	dense = nil
	cleanupStarted := time.Now()
	observeGC(observation)
	if observation != nil {
		observation.cleanupNs += float64(time.Since(cleanupStarted).Nanoseconds())
	}
	return checksum
}

type schedulerObservation struct {
	operationNs      []float64
	firstSelections  uint64
	secondSelections uint64
}

func benchmarkSchedulerWork(rounds int, observation *schedulerObservation) int {
	checksum := 0
	for index := 0; index < rounds; index++ {
		started := time.Now()
		first := MakeChannel(1)
		second := MakeChannel(1)
		if index%2 == 0 {
			Send(first, index+11)
			if observation != nil {
				observation.firstSelections++
			}
		} else {
			Send(second, index+11)
			if observation != nil {
				observation.secondSelections++
			}
		}
		checksum = (checksum + ((index+1)*SelectReceive(first, second))%1000000007) % 1000000007
		if observation != nil {
			observation.operationNs = append(
				observation.operationNs, float64(time.Since(started).Nanoseconds()))
		}
	}
	return checksum
}

func benchmarkBlockedSelect() (float64, int) {
	started := time.Now()
	first := MakeChannel(1)
	second := MakeChannel(1)
	entered := make(chan struct{})
	result := make(chan int, 1)
	go func() {
		close(entered)
		result <- SelectReceive(first, second)
	}()
	<-entered
	runtime.Gosched()
	Send(first, 73)
	outcome := <-result
	return float64(time.Since(started).Nanoseconds()), outcome
}

func benchmarkCorrectness() bool {
	slice := SliceWork(64)
	mapped := MapWork(64)
	collected := benchmarkGCWork(nil)
	scheduled := benchmarkSchedulerWork(64, nil)
	if slice != sliceChecksum || mapped != mapChecksum || collected != gcChecksum || scheduled != schedulerChecksum {
		return false
	}
	fmt.Printf("CAPSULE %d %d %d %d\n", slice, mapped, collected, scheduled)
	return true
}

func benchmarkName(family string) string {
	switch family {
	case "slice":
		return "BenchmarkBook11Slice"
	case "map":
		return "BenchmarkBook11Map"
	case "gc":
		return "BenchmarkBook11GC"
	case "scheduler":
		return "BenchmarkBook11Scheduler"
	default:
		return ""
	}
}

func runCoreBenchmark(family string, iterations int) bool {
	name := benchmarkName(family)
	if name == "" || iterations <= 0 || iterations > 1000000 {
		return false
	}
	runtime.GC()
	var before runtime.MemStats
	var after runtime.MemStats
	runtime.ReadMemStats(&before)
	resourcesBefore := readResourceSnapshot()
	checksum := 0
	operationNs := make([]float64, 0, iterations)
	gcMetrics := gcObservation{}
	schedulerMetrics := schedulerObservation{}
	adapterCalibrationNs := 0.0
	if family == "scheduler" {
		calibrationStarted := time.Now()
		func() {}()
		adapterCalibrationNs = float64(time.Since(calibrationStarted).Nanoseconds()) / float64(iterations)
	}
	started := time.Now()
	switch family {
	case "slice":
		for index := 0; index < iterations; index++ {
			operationStarted := time.Now()
			checksum = (checksum*31 + SliceWork(64)) % 1000000007
			operationNs = append(operationNs, float64(time.Since(operationStarted).Nanoseconds()))
		}
	case "map":
		for index := 0; index < iterations; index++ {
			operationStarted := time.Now()
			checksum = (checksum*31 + MapWork(64)) % 1000000007
			operationNs = append(operationNs, float64(time.Since(operationStarted).Nanoseconds()))
		}
	case "gc":
		for index := 0; index < iterations; index++ {
			operationStarted := time.Now()
			checksum = (checksum*31 + benchmarkGCWork(&gcMetrics)) % 1000000007
			operationNs = append(operationNs, float64(time.Since(operationStarted).Nanoseconds()))
		}
	case "scheduler":
		checksum = benchmarkSchedulerWork(iterations, &schedulerMetrics)
		operationNs = schedulerMetrics.operationNs
	}
	elapsed := time.Since(started)
	benchmarkSink = checksum
	resourcesAfter := readResourceSnapshot()
	runtime.ReadMemStats(&after)
	blockedSelectWallNs := 0.0
	blockedSelectOutcome := 0
	if family == "scheduler" {
		blockedSelectWallNs, blockedSelectOutcome = benchmarkBlockedSelect()
		if blockedSelectOutcome != 220 {
			return false
		}
	}
	if len(operationNs) != iterations {
		return false
	}
	denominator := float64(iterations)
	fmt.Printf("%s %d %.9f ns/op %.9f B/op %.9f allocs/op %.9f cpu-ns/op %.9f max-rss-B "+
		"%.9f op-p50-ns %.9f op-p95-ns %.9f op-p99-ns %.9f op-max-ns",
		name, iterations, float64(elapsed.Nanoseconds())/denominator,
		float64(after.TotalAlloc-before.TotalAlloc)/denominator,
		float64(after.Mallocs-before.Mallocs)/denominator,
		(resourcesAfter.cpuNs-resourcesBefore.cpuNs)/denominator,
		resourcesAfter.maxRSSBytes, percentile(operationNs, 0.50),
		percentile(operationNs, 0.95), percentile(operationNs, 0.99), maximum(operationNs))
	if family == "gc" {
		forcedTotal := 0.0
		for _, value := range gcMetrics.forcedCollectionNs {
			forcedTotal += value
		}
		providerPauseTotal := 0.0
		for _, value := range gcMetrics.providerPauseNs {
			providerPauseTotal += value
		}
		reclaimedBytes := uint64(0)
		if before.HeapAlloc+(after.TotalAlloc-before.TotalAlloc) >= after.HeapAlloc {
			reclaimedBytes = before.HeapAlloc + (after.TotalAlloc - before.TotalAlloc) - after.HeapAlloc
		}
		fmt.Printf(" %.9f forced-gc-count/op %.9f forced-gc-wall-ns/op %.9f forced-gc-p50-ns "+
			"%.9f forced-gc-p95-ns %.9f forced-gc-p99-ns %.9f forced-gc-max-ns "+
			"%.9f deep-ns/op %.9f churn-ns/op %.9f dense-ns/op %.9f large-ns/op "+
			"%.9f cleanup-ns/op %.9f provider-collections/op %.9f provider-reclaimed-objects/op "+
			"%.9f provider-reclaimed-B/op %.9f provider-scanned-objects/op "+
			"%.9f provider-pause-total-ns/op %.9f provider-pause-p50-ns "+
			"%.9f provider-pause-p95-ns %.9f provider-pause-p99-ns "+
			"%.9f provider-pause-max-ns %.9f heap-live-peak-B %.9f heap-committed-peak-B",
			float64(len(gcMetrics.forcedCollectionNs))/denominator, forcedTotal/denominator,
			percentile(gcMetrics.forcedCollectionNs, 0.50),
			percentile(gcMetrics.forcedCollectionNs, 0.95),
			percentile(gcMetrics.forcedCollectionNs, 0.99), maximum(gcMetrics.forcedCollectionNs),
			gcMetrics.deepNs/denominator, gcMetrics.churnNs/denominator,
			gcMetrics.denseNs/denominator, gcMetrics.largeNs/denominator,
			gcMetrics.cleanupNs/denominator, float64(after.NumGC-before.NumGC)/denominator,
			float64(after.Frees-before.Frees)/denominator, float64(reclaimedBytes)/denominator,
			-1.0, providerPauseTotal/denominator, percentile(gcMetrics.providerPauseNs, 0.50),
			percentile(gcMetrics.providerPauseNs, 0.95),
			percentile(gcMetrics.providerPauseNs, 0.99), maximum(gcMetrics.providerPauseNs),
			float64(gcMetrics.peakLiveBytes), float64(gcMetrics.peakCommittedBytes))
	} else if family == "scheduler" {
		first := float64(schedulerMetrics.firstSelections)
		second := float64(schedulerMetrics.secondSelections)
		imbalance := first - second
		if imbalance < 0 {
			imbalance = -imbalance
		}
		fmt.Printf(" %.9f operations/s %.9f adapter-calibration-ns/op %.9f select-first/op "+
			"%.9f select-second/op %.9f fairness-imbalance %.9f scheduler-spawns/op "+
			"%.9f scheduler-dispatches/op %.9f scheduler-parks/op %.9f scheduler-wakes/op "+
			"%.9f scheduler-cancels/op %.9f scheduler-local-enqueues/op "+
			"%.9f scheduler-global-enqueues/op %.9f scheduler-runnext-enqueues/op "+
			"%.9f blocked-select-wall-ns %.9f blocked-select-outcome "+
			"%.9f blocking-provider-parks %.9f blocking-provider-wakes "+
			"%.9f blocking-provider-consumed %.9f blocking-provider-cancels "+
			"%.9f blocking-provider-rejected-transitions",
			denominator*1e9/float64(elapsed.Nanoseconds()), adapterCalibrationNs,
			first/denominator, second/denominator, imbalance/denominator,
			0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
			blockedSelectWallNs, float64(blockedSelectOutcome),
			-1.0, -1.0, -1.0, -1.0, -1.0)
	}
	fmt.Printf("\n")
	fmt.Printf("SINK %d\n", benchmarkSink)
	return true
}

func currentRSSBytes() uint64 {
	contents, errorValue := os.ReadFile("/proc/self/statm")
	if errorValue != nil {
		return 0
	}
	fields := strings.Fields(string(contents))
	if len(fields) < 2 {
		return 0
	}
	residentPages, errorValue := strconv.ParseUint(fields[1], 10, 64)
	if errorValue != nil {
		return 0
	}
	return residentPages * uint64(os.Getpagesize())
}

func liveHeapBytes() uint64 {
	var statistics runtime.MemStats
	runtime.ReadMemStats(&statistics)
	return statistics.HeapAlloc
}

func triangularChecksum(rounds int) int {
	const modulus = 1000000007
	first := uint64(rounds)
	second := first + 1
	var product uint64
	if first%2 == 0 {
		product = (first / 2 % modulus) * (second % modulus)
	} else {
		product = (first % modulus) * (second / 2 % modulus)
	}
	return int(product % modulus)
}

func channelChecksum(rounds int) int {
	checksum := 0
	for index := 0; index < rounds; index++ {
		value := index + 11
		selected := value*3 + 1
		if index%2 != 0 {
			selected = value*5 + 2
		}
		checksum = (checksum + ((index+1)*selected)%1000000007) % 1000000007
	}
	return checksum
}

func benchmarkSchedulerYield(rounds int) int {
	checksum := 0
	for index := 0; index < rounds; index++ {
		runtime.Gosched()
		checksum = (checksum + index + 1) % 1000000007
	}
	return checksum
}

func steadyBatch(family string, rounds int) (int, bool) {
	checksum := 0
	switch family {
	case "slice":
		for index := 0; index < rounds; index++ {
			value := SliceWork(64)
			if value != sliceChecksum {
				return 0, false
			}
			checksum = (checksum*31 + value) % 1000000007
		}
	case "map":
		for index := 0; index < rounds; index++ {
			value := MapWork(64)
			if value != mapChecksum {
				return 0, false
			}
			checksum = (checksum*31 + value) % 1000000007
		}
	case "gc":
		for index := 0; index < rounds; index++ {
			value := benchmarkGCWork(nil)
			if value != gcChecksum {
				return 0, false
			}
			checksum = (checksum*31 + value) % 1000000007
		}
	case "scheduler":
		checksum = benchmarkSchedulerYield(rounds)
		if checksum != triangularChecksum(rounds) {
			return 0, false
		}
	case "channel":
		checksum = benchmarkSchedulerWork(rounds, nil)
		if checksum != channelChecksum(rounds) {
			return 0, false
		}
	default:
		return 0, false
	}
	return checksum, true
}

type steadyRuntimeObservation struct {
	SchemaID                 string   `json:"schema_id"`
	Implementation           string   `json:"implementation"`
	Family                   string   `json:"family"`
	DurationRequestedSeconds uint64   `json:"duration_requested_seconds"`
	ElapsedNs                uint64   `json:"elapsed_ns"`
	MinimumWindows           uint64   `json:"minimum_windows"`
	WindowCount              uint64   `json:"window_count"`
	BatchSize                uint64   `json:"batch_size"`
	Operations               uint64   `json:"operations"`
	OracleFailures           uint64   `json:"oracle_failures"`
	RollingChecksum          int      `json:"rolling_checksum"`
	CPUNs                    uint64   `json:"cpu_ns"`
	WindowElapsedNs          []uint64 `json:"window_elapsed_ns"`
	WindowOperations         []uint64 `json:"window_operations"`
	WindowEndNs              []uint64 `json:"window_end_ns"`
	RSSSamplesBytes          []uint64 `json:"rss_samples_bytes"`
	LiveHeapSamplesBytes     []uint64 `json:"live_heap_samples_bytes"`
}

type steadyChannelState struct {
	first  chan int
	second chan int
}

func newSteadyChannelState() *steadyChannelState {
	return &steadyChannelState{first: MakeChannel(1), second: MakeChannel(1)}
}

func (state *steadyChannelState) run(rounds int) int {
	checksum := 0
	for index := 0; index < rounds; index++ {
		value := index + 11
		if index%2 == 0 {
			Send(state.first, value)
		} else {
			Send(state.second, value)
		}
		checksum = (checksum + ((index+1)*SelectReceive(state.first, state.second))%1000000007) %
			1000000007
	}
	return checksum
}

func runSteady(family string, durationSeconds, minimumWindows int) bool {
	if family != "scheduler" && family != "channel" && family != "map" &&
		family != "slice" && family != "gc" {
		return false
	}
	runtime.GC()
	var channelState *steadyChannelState
	if family == "channel" {
		channelState = newSteadyChannelState()
	}
	steady := func(rounds int) (int, bool) {
		if channelState != nil {
			checksum := channelState.run(rounds)
			return checksum, checksum == channelChecksum(rounds)
		}
		return steadyBatch(family, rounds)
	}
	const targetWindowNs = int64(10000000)
	const maximumBatch = 8192
	batch := 1
	for calibration := 0; calibration < 8; calibration++ {
		calibrationStarted := time.Now()
		if _, ok := steady(batch); !ok {
			return false
		}
		calibrationNs := time.Since(calibrationStarted).Nanoseconds()
		if calibrationNs < 1 {
			calibrationNs = 1
		}
		if (calibrationNs >= targetWindowNs/2 && calibrationNs <= targetWindowNs*2) ||
			batch == maximumBatch {
			break
		}
		batch = int(int64(batch) * targetWindowNs / calibrationNs)
		if batch < 1 {
			batch = 1
		}
		if batch > maximumBatch {
			batch = maximumBatch
		}
	}
	runtime.GC()

	windowElapsedNs := make([]uint64, 0, 200000)
	windowOperations := make([]uint64, 0, 200000)
	windowEndNs := make([]uint64, 0, 200000)
	rssSamples := make([]uint64, 0, durationSeconds*10+4)
	liveHeapSamples := make([]uint64, 0, durationSeconds*10+4)
	runtime.GC()
	rssSamples = append(rssSamples, currentRSSBytes())
	liveHeapSamples = append(liveHeapSamples, liveHeapBytes())
	resourcesBefore := readResourceSnapshot()
	started := time.Now()
	requestedDeadline := started.Add(time.Duration(durationSeconds) * time.Second)
	maintenanceDeadline := started.Add(100 * time.Millisecond)
	operations := uint64(0)
	oracleFailures := uint64(0)
	rollingChecksum := 0
	for time.Now().Before(requestedDeadline) || len(windowElapsedNs) < minimumWindows {
		windowStarted := time.Now()
		checksum, ok := steady(batch)
		if !ok {
			oracleFailures++
		}
		windowStopped := time.Now()
		elapsed := windowStopped.Sub(windowStarted).Nanoseconds()
		if elapsed < 1 {
			elapsed = 1
		}
		windowElapsedNs = append(windowElapsedNs, uint64(elapsed))
		windowOperations = append(windowOperations, uint64(batch))
		windowEndNs = append(windowEndNs, uint64(windowStopped.Sub(started).Nanoseconds()))
		operations += uint64(batch)
		rollingChecksum = (rollingChecksum*1009 + checksum) % 1000000007
		if !windowStopped.Before(maintenanceDeadline) {
			if family == "slice" || family == "map" {
				runtime.GC()
			}
			rssSamples = append(rssSamples, currentRSSBytes())
			liveHeapSamples = append(liveHeapSamples, liveHeapBytes())
			for !maintenanceDeadline.After(windowStopped) {
				maintenanceDeadline = maintenanceDeadline.Add(100 * time.Millisecond)
			}
		}
	}
	runtime.GC()
	completed := time.Now()
	rssSamples = append(rssSamples, currentRSSBytes())
	liveHeapSamples = append(liveHeapSamples, liveHeapBytes())
	resourcesAfter := readResourceSnapshot()
	benchmarkSink = rollingChecksum
	observation := steadyRuntimeObservation{
		SchemaID: "lions.performance.book-12-steady-runtime-observation.v1",
		Implementation: "go1.24.6", Family: family,
		DurationRequestedSeconds: uint64(durationSeconds),
		ElapsedNs: uint64(completed.Sub(started).Nanoseconds()),
		MinimumWindows: uint64(minimumWindows), WindowCount: uint64(len(windowElapsedNs)),
		BatchSize: uint64(batch), Operations: operations, OracleFailures: oracleFailures,
		RollingChecksum: rollingChecksum,
		CPUNs: uint64(resourcesAfter.cpuNs - resourcesBefore.cpuNs),
		WindowElapsedNs: windowElapsedNs, WindowOperations: windowOperations,
		WindowEndNs: windowEndNs, RSSSamplesBytes: rssSamples,
		LiveHeapSamplesBytes: liveHeapSamples,
	}
	if json.NewEncoder(os.Stdout).Encode(&observation) != nil {
		return false
	}
	return oracleFailures == 0
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "correctness" {
		if !benchmarkCorrectness() {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "steady" {
		durationSeconds, durationError := strconv.Atoi(os.Args[3])
		minimumWindows, windowsError := strconv.Atoi(os.Args[4])
		if durationError != nil || windowsError != nil || durationSeconds <= 0 ||
			durationSeconds > 3600 || minimumWindows <= 0 ||
			!runSteady(os.Args[2], durationSeconds, minimumWindows) {
			os.Exit(2)
		}
		return
	}
	if len(os.Args) != 4 || os.Args[1] != "benchmark" {
		os.Exit(2)
	}
	iterations, errorValue := strconv.Atoi(os.Args[3])
	if errorValue != nil || !runCoreBenchmark(os.Args[2], iterations) {
		os.Exit(2)
	}
}
