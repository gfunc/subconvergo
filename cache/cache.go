package cache

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type CacheManager struct {
	basePath string
	locks    sync.Map // map[string]*sync.RWMutex
}

var GlobalManager *CacheManager

func Init(basePath string) {
	GlobalManager = &CacheManager{
		basePath: filepath.Join(basePath, "cache"),
	}
	os.MkdirAll(GlobalManager.basePath, 0755)
}

func (cm *CacheManager) getLock(key string) *sync.RWMutex {
	lock, _ := cm.locks.LoadOrStore(key, &sync.RWMutex{})
	return lock.(*sync.RWMutex)
}

func (cm *CacheManager) GetKey(url string) string {
	hash := md5.Sum([]byte(url))
	return hex.EncodeToString(hash[:])
}

func (cm *CacheManager) Get(key string, ttl int) ([]byte, bool) {
	lock := cm.getLock(key)
	lock.RLock()
	defer lock.RUnlock()

	path := filepath.Join(cm.basePath, key)
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}

	// Check TTL
	if time.Since(info.ModTime()).Seconds() > float64(ttl) {
		return nil, false
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}

	return data, true
}

func (cm *CacheManager) GetStale(key string) ([]byte, bool) {
	lock := cm.getLock(key)
	lock.RLock()
	defer lock.RUnlock()

	path := filepath.Join(cm.basePath, key)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (cm *CacheManager) Set(key string, data []byte) error {
	lock := cm.getLock(key)
	lock.Lock()
	defer lock.Unlock()

	path := filepath.Join(cm.basePath, key)
	return os.WriteFile(path, data, 0644)
}

func (cm *CacheManager) Flush() error {
	// Simple implementation: remove all files in cache dir
	dir, err := os.ReadDir(cm.basePath)
	if err != nil {
		return err
	}
	for _, d := range dir {
		os.RemoveAll(filepath.Join(cm.basePath, d.Name()))
	}
	return nil
}
