package auth

import (
	"errors"
	"os"

	"github.com/tknie/flynn"
	"github.com/tknie/flynn/common"
	"github.com/tknie/log"
)

type authDatabase struct {
	layer  string
	ref    *common.Reference
	query  string
	enable bool
}

var listAuthDatabase = make([]*authDatabase, 0)

// RegisterTargetForAuth register principal hooks
func RegisterTargetForAuth(layer, URL, query string) error {
	log.Log.Debugf("Register target for auth databases: %s/%s", layer, URL)
	log.Log.Debugf("Query: %s", query)
	u := os.ExpandEnv(URL)
	ref, _, err := common.NewReference(u)
	if err != nil {
		log.Log.Errorf("Error creating reference for %s: %v", layer, err)
		return err
	}
	listAuthDatabase = append(listAuthDatabase, &authDatabase{layer, ref, query, true})
	log.Log.Debugf("Auth databases: %d", len(listAuthDatabase))
	return nil
}

// RegisterDatabaseForAuth register principal hooks
func RegisterDatabaseForAuth(layer, URL, query string) error {
	log.Log.Debugf("Register database for auth databases: %s/%s", layer, URL)
	log.Log.Debugf("Query: %s", query)
	u := os.ExpandEnv(URL)
	ref, _, err := common.NewReference(u)
	if err != nil {
		log.Log.Errorf("Error creating reference for %s: %v", layer, err)
		return err
	}
	listAuthDatabase = append(listAuthDatabase, &authDatabase{layer, ref, query, true})
	log.Log.Debugf("Auth databases: %d", len(listAuthDatabase))
	return nil
}

// callDatabaseAuthenticate authenticate user and password to database
func callDatabaseAuthenticate(dbName, userName, passwd string) error {
	log.Log.Debugf("Check %d auth databases", len(listAuthDatabase))
	for _, ad := range listAuthDatabase {
		ref := ad.ref
		if ref == nil {
			log.Log.Errorf("Reference is nil for %s", ad.layer)
			continue
		}
		id, err := flynn.Handle(ad.layer, ref.FormatDSNPwd(passwd))
		if id == 0 {
			log.Log.Errorf("Handle is nil for %s", ad.layer)
			continue
		}
		if err != nil {
			log.Log.Errorf("Handle is nil for %s: %v", ad.layer, err)
			continue
		}
		err = id.Login(userName, passwd)
		if err == nil {
			id.Close()
			return nil
		}
		id.Close()
		log.Log.Errorf("Error authenticate to %s -> %v\n", dbName, err)
	}
	return errors.New("password authentication failed for user")
}

// check create short test database connection
func (adb *authDatabase) check(URL string) error {
	log.Log.Debugf("Check on layer %s: %s", adb.layer, URL)
	id, err := flynn.Handle(adb.layer, URL)
	if err != nil {
		return err
	}
	defer id.Close()

	_, err = id.BatchSelect(adb.query)
	if err != nil {
		return err
	}

	return nil
}
