package com.chaosshield.engine.repository;

import com.chaosshield.engine.entity.SecurityEventDocument;
import org.springframework.data.repository.CrudRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface SecurityEventRepository extends CrudRepository<SecurityEventDocument, String> {
    // Spring completely writes all the save/delete database code for us behind the scenes!
}